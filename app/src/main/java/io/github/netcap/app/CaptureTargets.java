package io.github.netcap.app;

import java.util.*;
import org.json.*;

/** Package names are durable identities; UIDs are resolved afresh for each capture. */
final class CaptureTargets {
    static final String EXTRA = "captureTargets";
    static final class Target {
        final int uid;
        final String packageName, label;

        Target(String packageName, String label) {
            this(-1, packageName, label);
        }

        Target(int uid, String packageName, String label) {
            this.uid = uid;
            this.packageName = packageName;
            this.label = label == null || label.isEmpty() ? packageName : label;
        }

        String key() {
            return packageName;
        }

        JSONObject json() throws JSONException {
            return new JSONObject().put("package", packageName).put("label", label);
        }
    }

    static List<Target> read(String value) throws JSONException {
        JSONArray rows = new JSONArray(value);
        Map<String, Target> targets = new LinkedHashMap<>();
        for (int i = 0; i < rows.length(); i++) {
            JSONObject row = rows.getJSONObject(i);
            String pkg = row.getString("package");
            if (!pkg.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*"))
                throw new JSONException("抓包目标包名无效");
            // Older versions saved PID, start time and UID. None is a durable identity.
            targets.putIfAbsent(pkg, new Target(pkg, row.optString("label", pkg)));
        }
        return new ArrayList<>(targets.values());
    }

    interface UidResolver {
        int uid(String packageName) throws Exception;
    }

    static List<Target> resolve(Collection<Target> targets, UidResolver resolver) throws Exception {
        List<Target> resolved = new ArrayList<>();
        for (Target target : targets) {
            int uid = resolver.uid(target.packageName);
            if (uid < 0)
                throw new IllegalArgumentException("无法解析应用：" + target.packageName);
            resolved.add(new Target(uid, target.packageName, target.label));
        }
        return resolved;
    }

    static JSONArray json(Collection<Target> targets) throws JSONException {
        JSONArray rows = new JSONArray();
        for (Target target : targets)
            rows.put(target.json());
        return rows;
    }

    static Set<Integer> uids(Collection<Target> targets) {
        Set<Integer> uids = new LinkedHashSet<>();
        for (Target target : targets) {
            if (target.uid < 0)
                throw new IllegalArgumentException("尚未解析应用：" + target.packageName);
            uids.add(target.uid);
        }
        return uids;
    }

    static JSONArray sessionJson(Collection<Target> targets) throws JSONException {
        JSONArray rows = new JSONArray();
        for (Target target : targets)
            rows.put(target.json().put("uid", target.uid));
        return rows;
    }

    static String commandArgument(Collection<Target> targets) {
        if (targets.isEmpty())
            return "-1";
        List<String> rules = new ArrayList<>();
        for (int uid : uids(targets))
            rules.add(Integer.toString(uid));
        return "uids:" + String.join(",", rules);
    }
}
