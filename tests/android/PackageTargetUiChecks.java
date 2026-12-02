package io.github.netcap.app;

import android.app.*;
import android.content.*;
import android.os.Bundle;
import android.view.*;
import android.view.inspector.WindowInspector;
import android.widget.*;
import java.lang.reflect.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import org.json.*;

/** Process-list fixture checks; no Root or live traffic. Durable identity is the package. */
public final class PackageTargetUiChecks extends Instrumentation {
    private int checks;
    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }
    @Override public void runOnMainSync(Runnable action) {
        AtomicReference<Throwable> error = new AtomicReference<>();
        super.runOnMainSync(() -> { try { action.run(); } catch (Throwable e) { error.set(e); } });
        if (error.get() != null) throw new AssertionError(error.get());
    }
    private void check(boolean value, String message) {
        checks++; if (!value) throw new AssertionError(message);
    }
    private Object field(Object object, Class<?> type, String name) {
        try { Field f = type.getDeclaredField(name); f.setAccessible(true); return f.get(object); }
        catch (Exception e) { throw new AssertionError(e); }
    }
    private WorkspaceUi workspace() {
        Object service = field(null, CaptureService.class, "instance");
        return service == null ? null : (WorkspaceUi) field(service, CaptureService.class, "workspace");
    }
    private void set(Object object, Class<?> type, String name, Object value) {
        try { Field f = type.getDeclaredField(name); f.setAccessible(true); f.set(object, value); }
        catch (Exception e) { throw new AssertionError(e); }
    }
    private List<Object> processes(int firstPid) {
        try {
            List<Object> rows = new ArrayList<>();
            Class<?> type = Class.forName("io.github.netcap.app.WorkspaceUi$AppEntry");
            Constructor<?> constructor = type.getDeclaredConstructor(); constructor.setAccessible(true);
            for (int i = 0; i < 3; i++) {
                Object row = constructor.newInstance();
                String pkg = i < 2 ? "com.android.chrome" : "test.unselected";
                set(row, type, "pkg", pkg); set(row, type, "name", "Fixture " + i);
                set(row, type, "cmd", pkg + (i == 1 ? ":worker" : ""));
                set(row, type, "uid", 14000 + i); set(row, type, "pid", i < 2 ? firstPid + i : 88888);
                set(row, type, "started", (long) firstPid + i); set(row, type, "rss", 102400L);
                rows.add(row);
            }
            return rows;
        } catch (Exception e) { throw new AssertionError(e); }
    }
    private void openFixture(int firstPid) {
        CaptureService service = (CaptureService) field(null, CaptureService.class, "instance");
        WorkspaceUi work = new WorkspaceUi(service);
        set(work, WorkspaceUi.class, "processBusy", true);
        set(work, WorkspaceUi.class, "processCache", processes(firstPid));
        set(service, CaptureService.class, "workspace", work);
        service.openWorkspace();
    }
    private void call(Object object, String method) {
        try { Method m = object.getClass().getDeclaredMethod(method); m.setAccessible(true); m.invoke(object); }
        catch (Exception e) { throw new AssertionError(e); }
    }
    private View find(View view, String text) {
        if (view instanceof TextView && text.contentEquals(((TextView) view).getText()) && view.isShown()) return view;
        if (view instanceof ViewGroup) for (int i = 0; i < ((ViewGroup) view).getChildCount(); i++) {
            View found = find(((ViewGroup) view).getChildAt(i), text); if (found != null) return found;
        }
        return null;
    }
    private View find(String text) {
        List<View> roots = WindowInspector.getGlobalWindowViews();
        for (int i = roots.size() - 1; i >= 0; i--) { View v = find(roots.get(i), text); if (v != null) return v; }
        return null;
    }
    private <T extends View> T child(View v, Class<T> type) {
        if (type.isInstance(v)) return type.cast(v);
        if (v instanceof ViewGroup) for (int i = 0; i < ((ViewGroup) v).getChildCount(); i++) {
            T match = child(((ViewGroup) v).getChildAt(i), type); if (match != null) return match;
        }
        return null;
    }
    private void await(String message, BooleanSupplier condition) throws Exception {
        long deadline = android.os.SystemClock.uptimeMillis() + 15000;
        while (android.os.SystemClock.uptimeMillis() < deadline) {
            boolean[] ready = {false}; runOnMainSync(() -> ready[0] = condition.getAsBoolean());
            if (ready[0]) { check(true, message); return; } Thread.sleep(100);
        }
        throw new AssertionError(message);
    }
    private void tap(String text) {
        View v = find(text); check(v != null && v.isEnabled() && v.performClick(), "tap " + text);
    }
    @SuppressWarnings("unchecked")
    private void restore(SharedPreferences prefs, Map<String, ?> values) {
        SharedPreferences.Editor e = prefs.edit().clear();
        for (Map.Entry<String, ?> row : values.entrySet()) {
            Object v = row.getValue(); String k = row.getKey();
            if (v instanceof String) e.putString(k, (String) v);
            else if (v instanceof Integer) e.putInt(k, (Integer) v);
            else if (v instanceof Long) e.putLong(k, (Long) v);
            else if (v instanceof Boolean) e.putBoolean(k, (Boolean) v);
            else if (v instanceof Float) e.putFloat(k, (Float) v);
            else if (v instanceof Set) e.putStringSet(k, (Set<String>) v);
        }
        e.commit();
    }
    @Override public void onStart() {
        super.onStart();
        Context c = getTargetContext();
        SharedPreferences prefs = c.getSharedPreferences("settings", 0);
        Map<String, ?> backup = new HashMap<>(prefs.getAll());
        Activity activity = null; Throwable error = null;
        try {
            check(!CaptureService.isRunning() && !CaptureService.active, "no existing capture");
            String pkg = "com.android.chrome";
            int uid = c.getPackageManager().getApplicationInfo(pkg, 0).uid;
            JSONArray old = new JSONArray();
            for (int pid : new int[] {88888, 99999})
                old.put(new JSONObject().put("package", pkg).put("label", "Chrome fixture")
                    .put("uid", uid).put("pid", pid).put("started", 123).put("process", pkg + ":worker"));
            prefs.edit().putString(CaptureTargets.EXTRA, old.toString()).putInt("pid", 88888)
                .putLong("rss", 111).putBoolean("scopeChosen", true).commit();
            activity = startActivitySync(new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            c.startForegroundService(new Intent(c, CaptureService.class).setAction(CaptureService.TOOL_START));
            await("tool ready", CaptureService::isRunning);
            runOnMainSync(() -> openFixture(4001));
            await("workspace ready", () -> workspace() != null && workspace().isVisible());
            JSONArray saved = new JSONArray(prefs.getString(CaptureTargets.EXTRA, ""));
            check(saved.length() == 1 && saved.getJSONObject(0).length() == 2, "old PIDs migrate to one package");
            check(!prefs.contains("pid") && !prefs.contains("rss"), "stale process metadata removed");
            runOnMainSync(() -> call(workspace(), "processDialog"));
            await("process picker", () -> find("选择要抓包的进程") != null && find("确认选择 (1)") != null);
            runOnMainSync(() -> {
                View root = find("选择要抓包的进程").getRootView();
                ListView list = child(root, ListView.class);
                check(list.getCount() == 3, "one row per PID including same-package processes");
                check(find(root, "PID 4001 · com.android.chrome") != null, "PID and package visible");
                check(find(root, "PID 4002 · com.android.chrome:worker") != null, "child process remains separate");
                check(!child(list.getChildAt(2), CheckBox.class).isChecked(), "reused old PID does not select other package");
                child(root, EditText.class).setText("4002");
                check(list.getCount() == 1, "PID search retained");
                child(root, EditText.class).setText(pkg);
                check(list.getCount() == 2, "package search shows both process IDs");
            });
            waitForIdleSync();
            runOnMainSync(() -> {
                ListView list = child(find("选择要抓包的进程").getRootView(), ListView.class);
                check(child(list.getChildAt(0), CheckBox.class).isChecked(), "new PID selected by package");
                list.performItemClick(list.getChildAt(0), 0, 0);
                check(!find("确认选择 (0)").isEnabled(), "explicit uncheck respected");
                list.performItemClick(list.getChildAt(0), 0, 0);
                tap("确认选择 (1)");
            });
            check(CaptureTargets.read(prefs.getString(CaptureTargets.EXTRA, "")).get(0).packageName.equals(pkg),
                "selection saves package");
            c.stopService(new Intent(c, CaptureService.class));
            await("service stopped", () -> !CaptureService.isRunning());
            c.startForegroundService(new Intent(c, CaptureService.class).setAction(CaptureService.TOOL_START));
            await("restarted tool ready", CaptureService::isRunning);
            runOnMainSync(() -> openFixture(5001));
            await("workspace recreated", () -> workspace() != null && workspace().isVisible());
            runOnMainSync(() -> call(workspace(), "processDialog"));
            await("selection survives recreation", () -> find("确认选择 (1)") != null);
            runOnMainSync(() -> {
                View root = find("选择要抓包的进程").getRootView();
                check(find(root, "PID 5001 · com.android.chrome") != null, "restart displays current PID");
                ListView list = child(root, ListView.class);
                check(child(list.getChildAt(0), CheckBox.class).isChecked(), "changed PID restores package selection");
                tap("取消");
                set(workspace(), WorkspaceUi.class, "processCache", new ArrayList<>());
                call(workspace(), "processDialog");
                ListView empty = child(find("选择要抓包的进程").getRootView(), ListView.class);
                check(empty.getCount() == 0, "exited process not replaced with installed-app row");
                tap("确认选择 (1)");
            });
            check(CaptureTargets.read(prefs.getString(CaptureTargets.EXTRA, "")).get(0).packageName.equals(pkg),
                "exited process retains durable package target");
            check(!CaptureService.active, "selection did not launch capture or require Root");
        } catch (Throwable e) { error = e; }
        finally {
            c.stopService(new Intent(c, CaptureService.class));
            try { await("cleanup", () -> !CaptureService.isRunning()); } catch (Throwable e) { if (error == null) error = e; }
            restore(prefs, backup);
            if (activity != null) { Activity a = activity; runOnMainSync(a::finish); }
        }
        Bundle result = new Bundle();
        result.putString("stream", error == null ? "PackageTargetUiChecks PASS " + checks + "; per-PID list, package memory, PID changes, exited selection\n"
            : "PackageTargetUiChecks FAIL: " + android.util.Log.getStackTraceString(error));
        finish(error == null ? Activity.RESULT_OK : Activity.RESULT_CANCELED, result);
    }
}
