package io.github.netcap.app;

import java.util.*;
import org.json.*;

public final class CaptureTargetsChecks {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }
    private interface Action { void run() throws Exception; }
    private static void rejects(Action action, String message) throws Exception {
        try { action.run(); } catch (Exception expected) { checks++; return; }
        throw new AssertionError(message);
    }
    public static void main(String[] args) throws Exception {
        JSONArray old = new JSONArray();
        for (int pid : new int[] {123, 456})
            old.put(new JSONObject().put("uid", 10001).put("pid", pid).put("started", 789)
                .put("package", "test.app").put("process", "test.app:worker").put("label", "Test"));
        List<CaptureTargets.Target> saved = CaptureTargets.read(old.toString());
        check(saved.size() == 1, "old processes merge by package");
        check(saved.get(0).key().equals("test.app"), "stable identity is package");
        check(saved.get(0).uid == -1, "old UID is not trusted");
        JSONObject durable = CaptureTargets.json(saved).getJSONObject(0);
        check(durable.length() == 2 && !durable.has("pid") && !durable.has("uid")
            && !durable.has("started"), "persist package and label only");
        List<CaptureTargets.Target> restored = CaptureTargets.read(CaptureTargets.json(saved).toString());
        check(restored.get(0).key().equals(saved.get(0).key()), "restart restores same package");
        rejects(() -> CaptureTargets.commandArgument(restored), "unresolved target must not capture all");
        List<CaptureTargets.Target> resolved = CaptureTargets.resolve(restored, pkg -> 10123);
        check(CaptureTargets.commandArgument(resolved).equals("uids:10123"), "resolve current UID");
        check(CaptureTargets.commandArgument(CaptureTargets.resolve(resolved, pkg -> 10456))
            .equals("uids:10456"), "reinstall resolves new UID, never stale identity");
        check(CaptureTargets.sessionJson(resolved).getJSONObject(0).getInt("uid") == 10123,
            "session records UID used for capture");
        rejects(() -> CaptureTargets.resolve(restored, pkg -> { throw new Exception("uninstalled"); }),
            "missing package must fail closed");
        rejects(() -> CaptureTargets.resolve(restored, pkg -> -1), "invalid UID must fail closed");
        List<CaptureTargets.Target> multi = CaptureTargets.read(
            "[{\"package\":\"test.a\"},{\"package\":\"test.b\"},{\"package\":\"test.c\"}]");
        resolved = CaptureTargets.resolve(multi, pkg -> pkg.equals("test.c") ? 10002 : 10001);
        check(CaptureTargets.commandArgument(resolved).equals("uids:10001,10002"),
            "multiple apps and shared UID deduplicate native rules");
        check(CaptureTargets.json(resolved).length() == 3, "shared UID keeps package selections");
        check(multi.get(0).label.equals("test.a"), "missing label falls back to package");
        check(CaptureTargets.commandArgument(CaptureTargets.read("[]")).equals("-1"), "explicit whole-device");
        for (String bad : new String[] {"", "test app", "test.app:worker", "../app", "test;id", "test..app"})
            rejects(() -> CaptureTargets.read(new JSONArray().put(new JSONObject().put("package", bad))
                .toString()), "invalid package rejected");
        rejects(() -> CaptureTargets.read("[{}]"), "missing package rejected");
        rejects(() -> CaptureTargets.read("[null]"), "invalid row rejected");
        System.out.println("CaptureTargetsChecks PASS " + checks);
    }
}
