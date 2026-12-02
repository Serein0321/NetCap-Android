package io.github.netcap.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.WindowInsets;
import android.view.inputmethod.EditorInfo;
import android.widget.*;
import org.json.JSONObject;

/** Explicit opt-in laboratory client proxy. Does not configure system proxy or Root routing. */
public final class TlsProxyActivity extends Activity {
    private HomeStyle style;
    private ThemePalette palette;
    private EditText host, port;
    private CheckBox consent;
    private Button start, stop;
    private TextView status;
    private LinearLayout sessionRows;
    private String sessionSignature = "";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final java.util.concurrent.ExecutorService io = java.util.concurrent.Executors.newSingleThreadExecutor();
    private boolean destroyed, loadingSessions;
    private final Runnable tick = new Runnable() {
        @Override public void run() { refresh(); handler.postDelayed(this, 1200); }
    };

    @Override public void onCreate(Bundle state) {
        setTheme(ThemeUi.app(this));
        super.onCreate(state);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        palette = ThemeUi.palette(this);
        style = new HomeStyle(this);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(palette.bg);
        scroll.setOnApplyWindowInsetsListener((v, in) -> {
            android.graphics.Insets safe = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            int keyboard = in.getInsets(WindowInsets.Type.ime()).bottom;
            v.setPadding(safe.left + style.dp(16), safe.top + style.dp(12), safe.right + style.dp(16),
                Math.max(safe.bottom, keyboard) + style.dp(24));
            return in;
        });
        FrameLayout frame = new FrameLayout(this);
        scroll.addView(frame);
        LinearLayout body = column();
        frame.addView(body, new FrameLayout.LayoutParams(-1, -2, Gravity.TOP | Gravity.CENTER_HORIZONTAL));
        frame.addOnLayoutChangeListener((v, a, b, c, d, e, f, g, h) -> {
            int width = Math.min(frame.getWidth(), style.dp(640));
            if (body.getLayoutParams().width != width) {
                body.getLayoutParams().width = width;
                body.requestLayout();
            }
        });
        body.addView(style.action("返回 · 不会自动停止已启动的代理", palette.accent, this::finish));
        body.addView(style.title("单域 TLS 测试代理", 24, palette.text));
        add(body, style.text("实验性显式 CONNECT · 非 Root 透明接管", 13, palette.warning));
        add(body, style.text("先在准备向导生成本机 CA。本页只适合自有或获授权、可手动配置代理且信任本机 CA 的测试客户端；不会修改系统代理，不代表支持游戏解密。仅单域/固定端口、TLS 1.2/1.3 与 HTTP/1.1；不支持 QUIC、HTTP/2、证书固定绕过或 mTLS 代持。", 13, palette.muted));
        host = editor("固定目标域名，例如 api.example.test", false);
        host.setId(1501);
        host.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        add(body, style.text("目标域名（不含 https://、路径或端口）", 13, palette.text));
        add(body, host);
        port = editor("443", true);
        port.setId(1502);
        port.setText("443");
        add(body, style.text("目标端口", 13, palette.text));
        add(body, port);
        consent = new CheckBox(this);
        consent.setId(1503);
        consent.setText("我有权分析此目标，理解明文字节可能包含账号、令牌与个人数据；同意本次测试记录到应用私有存储。");
        consent.setTextColor(palette.text);
        consent.setButtonTintList(android.content.res.ColorStateList.valueOf(palette.accent));
        add(body, consent);
        start = button(body, "启动单域测试代理", this::startProxy);
        start.setId(1504);
        stop = button(body, "停止代理并保存", this::stopProxy);
        stop.setId(1505);
        status = style.text("读取服务状态…", 13, palette.muted);
        status.setId(1506);
        status.setTextIsSelectable(true);
        add(body, status);
        add(body, style.text("运行后将显示实际的 127.0.0.1 监听端口。请在测试客户端显式配置 HTTP CONNECT 代理，并核对 CA；未配置的流量不会进入这里。离开本页不会停止代理，请使用停止按钮或通知操作。停止也不撤销 CA，已有连接可能需要重连。", 12, palette.muted));
        add(body, style.title("本机 TLS 会话", 17, palette.text));
        button(body, "刷新会话列表", () -> { sessionSignature = ""; loadSessions(); });
        sessionRows = column();
        add(body, sessionRows);
        if (state != null) {
            host.setText(state.getString("host", ""));
            port.setText(state.getString("port", "443"));
            consent.setChecked(state.getBoolean("consent"));
        }
        setContentView(scroll);
        scroll.requestApplyInsets();
        if (state != null) {
            int focus = state.getInt("focusId", -1);
            int y = state.getInt("scrollY");
            scroll.post(() -> {
                scroll.scrollTo(0, y);
                android.view.View field = findViewById(focus);
                if (field != null) {
                    field.requestFocus();
                    field.post(() -> revealInput(scroll, field));
                }
            });
        }
        scroll.getViewTreeObserver().addOnGlobalLayoutListener(() -> {
            android.view.View field = getCurrentFocus();
            if (field instanceof EditText) revealInput(scroll, field);
        });
    }

    /** Keep the focused editor inside the actual inset-padded viewport after rotation/IME changes. */
    private void revealInput(ScrollView scroll, android.view.View field) {
        if (field.getHeight()==0 || scroll.getHeight()==0) return;
        android.graphics.Rect bounds=new android.graphics.Rect(0,0,field.getWidth(),field.getHeight());
        scroll.offsetDescendantRectToMyCoords(field,bounds);
        int top=scroll.getScrollY()+scroll.getPaddingTop();
        int bottom=scroll.getScrollY()+scroll.getHeight()-scroll.getPaddingBottom();
        if(bounds.bottom>bottom)scroll.scrollBy(0,bounds.bottom-bottom);
        else if(bounds.top<top)scroll.scrollBy(0,bounds.top-top);
    }

    private void startProxy() {
        if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            new AlertDialog.Builder(this).setTitle("需要可见的停止通知")
                .setMessage("TLS 代理可能在离开页面后继续运行。请允许通知，以便查看状态和随时停止；授权后需再次点击启动，不会自动开启代理。")
                .setNegativeButton("取消",null).setPositiveButton("请求通知权限",(d,w)->requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},7510)).show();
            return;
        }
        android.app.NotificationManager nm=getSystemService(android.app.NotificationManager.class);
        android.app.NotificationChannel channel=nm.getNotificationChannel("tls-analysis");
        if (!nm.areNotificationsEnabled() || (channel!=null && channel.getImportance()==android.app.NotificationManager.IMPORTANCE_NONE)) {
            new AlertDialog.Builder(this).setTitle("通知被关闭，代理未启动")
                .setMessage("请在系统通知设置中打开 NetCap 的 TLS 显式代理通知，然后返回再次启动。")
                .setNegativeButton("取消",null).setPositiveButton("通知设置",(d,w)-> {
                    try {startActivity(new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(android.provider.Settings.EXTRA_APP_PACKAGE,getPackageName()));}
                    catch(Exception failure){status.setText("无法打开通知设置，请手动打开系统设置。");}
                }).show();return;
        }
        String name = host.getText().toString().trim();
        int number;
        try { number = Integer.parseInt(port.getText().toString()); }
        catch (NumberFormatException e) { port.setError("请输入 1–65535 的端口"); return; }
        if (!LoopbackTlsProxy.validTargetHost(name)) {
            host.setError("请输入单个域名，不含协议、路径或通配符"); return;
        }
        if (number < 1 || number > 65535) { port.setError("端口必须为 1–65535"); return; }
        if (!consent.isChecked()) { Toast.makeText(this, "请先确认授权与明文记录风险", Toast.LENGTH_LONG).show(); return; }
        try {
            startForegroundService(new Intent(this, TlsProxyService.class)
                .setAction("io.github.netcap.TLS_PROXY_START").putExtra("host", name.toLowerCase(java.util.Locale.ROOT)).putExtra("port", number));
            start.setEnabled(false);
            status.setText("已提交启动请求；等待服务确认，不代表 TLS 握手或解密成功。");
            handler.postDelayed(this::refresh, 250);
        } catch (Exception e) { status.setText("无法启动测试代理，请检查本机 CA、通知权限及服务状态。"); }
    }

    private void stopProxy() {
        try {
            startService(new Intent(this, TlsProxyService.class).setAction("io.github.netcap.TLS_PROXY_STOP"));
            stop.setEnabled(false);
            handler.postDelayed(this::refresh, 250);
        } catch (Exception e) { status.setText("无法提交停止请求，请使用通知中的停止操作并检查服务状态。"); }
    }

    private void refresh() {
        if (destroyed) return;
        if (!palette.id.equals(ThemeUi.palette(this).id)) { recreate(); return; }
        JSONObject snapshot = TlsProxyService.snapshot();
        String state = snapshot.optString("state", "idle");
        boolean busy = "starting".equals(state) || "running".equals(state) || "stopping".equals(state);
        // Never reset text, selection or focus during status polling.
        host.setEnabled(!busy);
        port.setEnabled(!busy);
        consent.setEnabled(!busy);
        start.setEnabled(!busy);
        stop.setEnabled("running".equals(state) || "starting".equals(state));
        String label = "running".equals(state) ? "代理正在监听（不等于已解密）"
            : "starting".equals(state) ? "启动中" : "stopping".equals(state) ? "停止保存中"
            : "error".equals(state) ? "代理需要检查" : "未运行";
        String endpoint = "running".equals(state) && snapshot.optInt("listenPort") > 0
            ? "\n测试客户端代理：127.0.0.1:" + snapshot.optInt("listenPort") : "";
        status.setText(label + endpoint + "\n固定目标：" + snapshot.optString("host", "—") + ":"
            + snapshot.optInt("targetPort") + "\n客户端→服务器明文字节：" + snapshot.optLong("uploaded")
            + "\n服务器→客户端明文字节：" + snapshot.optLong("downloaded")
            + "\n记录截断：" + (snapshot.optBoolean("recordTruncated") ? "是，不能视为完整记录" : "未报告")
            + "\n" + snapshot.optString("message", "")
            + "\n字节计数不是 HTTP 请求/响应解析结果，零字节不代表成功。");
        loadSessions();
    }

    private void loadSessions() {
        if (loadingSessions || destroyed) return;
        loadingSessions = true;
        io.execute(() -> {
            java.util.List<String> sessions;
            try { sessions = TlsProxyService.sessions(getApplicationContext()); }
            catch (Exception e) { sessions = java.util.Collections.emptyList(); }
            final java.util.List<String> found = sessions;
            runOnUiThread(() -> {
                if (destroyed || isFinishing()) return;
                loadingSessions = false;
                String signature = found.toString();
                if (signature.equals(sessionSignature)) return;
                sessionSignature = signature;
                sessionRows.removeAllViews();
                if (found.isEmpty()) sessionRows.addView(style.text("暂无可读会话，或私有存储不可用。", 12, palette.muted));
                int count = 0;
                for (String session : found) {
                    if (++count > 50) break;
                    button(sessionRows, "查看敏感明文预览 · " + session, () ->
                        new AlertDialog.Builder(this).setTitle("显示敏感 TLS 明文？")
                            .setMessage("预览会解密并在本机屏幕显示最多32KiB TLS application bytes，可能含口令、Cookie、令牌和个人数据；不是完整 HTTP 请求/响应。请确认周围环境，避免截图或录屏泄露。")
                            .setNegativeButton("取消", null)
                            .setPositiveButton("显示敏感明文", (dialog, which) -> preview(session)).show());
                    button(sessionRows,"PCAP 候选关联 · "+session,()->startActivity(new Intent(this,TlsCorrelationActivity.class).putExtra("sessionId",session)));
                    Button delete = button(sessionRows, "删除此私有记录 · " + session, () ->
                        new AlertDialog.Builder(this).setTitle("永久删除私有 TLS 记录？")
                            .setMessage("此操作不可恢复，只删除所选会话的私有记录；不会删除 CA、撤销系统信任或删除已导出的副本。当前正在运行的会话不能删除。")
                            .setNegativeButton("取消", null)
                            .setPositiveButton("永久删除", (dialog, which) -> deleteSession(session)).show());
                    delete.setTextColor(palette.error);
                }
            });
        });
    }
    private void deleteSession(String session) {
        JSONObject current = TlsProxyService.snapshot();
        String phase = current.optString("state");
        if (session.equals(current.optString("sessionId")) && ("running".equals(phase)
                || "starting".equals(phase) || "stopping".equals(phase))) {
            Toast.makeText(this, "当前会话正在运行或保存，请先停止后再删除", Toast.LENGTH_LONG).show();
            return;
        }
        io.execute(() -> {
            String outcome;
            try { TlsProxyService.deleteSession(getApplicationContext(), session); outcome = "已删除所选私有记录；CA 与系统信任未变更。"; }
            catch (Exception e) { outcome = "删除失败：会话可能正在使用或私有存储不可写。没有撤销 CA 信任。"; }
            final String message = outcome;
            runOnUiThread(() -> {
                if (destroyed || isFinishing()) return;
                Toast.makeText(this, message, Toast.LENGTH_LONG).show();
                sessionSignature = "";
                loadSessions();
            });
        });
    }

    private void preview(String session) {
        // Explicit click only. Do not read/decrypt session content in automatic polling.
        io.execute(() -> {
            String result;
            try { result = TlsProxyService.preview(getApplicationContext(), session); }
            catch (Exception e) { result = "会话不可读取或密钥不可用；这不代表空正文或成功。"; }
            final String text = result;
            runOnUiThread(() -> {
                if (destroyed || isFinishing()) return;
                TextView view = style.text(text, 13, palette.text);
                view.setPadding(style.dp(16), style.dp(16), style.dp(16), style.dp(16));
                // No selection/copy affordance for decrypted sensitive bytes.
                ScrollView scroll = new ScrollView(this);
                scroll.addView(view);
                AlertDialog dialog = new AlertDialog.Builder(this).setTitle("敏感明文预览 · 最多32KiB")
                    .setView(scroll).setPositiveButton("关闭", null).create();
                if (dialog.getWindow() != null)
                    dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
                dialog.show();
            });
        });
    }
    @Override protected void onResume() {
        super.onResume(); handler.removeCallbacks(tick); tick.run();
    }
    @Override protected void onPause() {
        handler.removeCallbacksAndMessages(null); super.onPause();
    }
    @Override protected void onDestroy() {
        destroyed = true; handler.removeCallbacksAndMessages(null); io.shutdownNow(); super.onDestroy();
    }
    @Override protected void onSaveInstanceState(Bundle state) {
        state.putString("host", host.getText().toString());
        state.putString("port", port.getText().toString());
        state.putBoolean("consent", consent.isChecked());
        android.view.View focused = getCurrentFocus();
        state.putInt("focusId", focused instanceof EditText ? focused.getId() : -1);
        android.view.View parent = (android.view.View) host.getParent();
        while (parent.getParent() instanceof android.view.View && !(parent instanceof ScrollView))
            parent = (android.view.View) parent.getParent();
        state.putInt("scrollY", parent instanceof ScrollView ? parent.getScrollY() : 0);
        super.onSaveInstanceState(state);
    }
    private LinearLayout column() {
        LinearLayout box = new LinearLayout(this); box.setOrientation(LinearLayout.VERTICAL); return box;
    }
    private void add(LinearLayout parent, android.view.View child) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, -2); p.topMargin = style.dp(12); parent.addView(child, p);
    }
    private EditText editor(String hint, boolean numeric) {
        EditText field = new EditText(this);
        field.setSingleLine(true);
        field.setTextColor(palette.text); field.setHintTextColor(palette.muted); field.setHint(hint);
        field.setTextSize(15); field.setMinHeight(style.dp(52));
        field.setImeOptions(EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_ACTION_DONE);
        if (numeric) field.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        return field;
    }
    private Button button(LinearLayout parent, String label, Runnable run) {
        Button b = style.button(label, false);
        b.setPadding(style.dp(12), style.dp(10), style.dp(12), style.dp(10));
        b.setOnClickListener(v -> run.run()); add(parent, b); return b;
    }
}
