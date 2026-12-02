package io.github.netcap.app;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Local CA preparation and explicit diagnostics; never installs trust or transparent routes. */
public final class TlsSetupActivity extends Activity {
    private HomeStyle style;
    private ThemePalette palette;
    private ScrollView scroll;
    private LinearLayout content;
    private int restoreY;
    private boolean advanced;
    private boolean awaitingSettings;
    private String notice = "";
    private final java.util.concurrent.ExecutorService probeExecutor =
        java.util.concurrent.Executors.newSingleThreadExecutor();
    private java.util.concurrent.Future<?> probeTask;
    private boolean destroyed, probing;
    private TlsReadiness.Snapshot readiness = TlsReadiness.unavailable();
    private String probeError = "";
    private String caDetails = "尚未读取本机 CA。生成只保存在应用私有区，不会安装证书或改变系统信任。";
    private boolean caBusy;
    private static final int EXPORT_CA = 7401, EXPORT_MODULE = 7402;

    @Override public void onCreate(Bundle state) {
        setTheme(ThemeUi.app(this));
        super.onCreate(state);
        palette = ThemeUi.palette(this);
        style = new HomeStyle(this);
        if (state != null) {
            advanced = state.getBoolean("advanced");
            restoreY = state.getInt("scroll");
            awaitingSettings = state.getBoolean("awaitingSettings");
            notice = state.getString("notice", "");
        }
        build();
    }

    private void build() {
        scroll = new ScrollView(this);
        scroll.setId(Ids.TLS_SCROLL);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setBackgroundColor(palette.bg);
        scroll.setOnApplyWindowInsetsListener((v, in) -> {
            android.graphics.Insets bars = in.getInsets(WindowInsets.Type.systemBars()
                | WindowInsets.Type.displayCutout());
            v.setPadding(bars.left + style.dp(16), bars.top + style.dp(12),
                bars.right + style.dp(16), bars.bottom + style.dp(24));
            return in;
        });
        FrameLayout frame = new FrameLayout(this);
        scroll.addView(frame, new ScrollView.LayoutParams(-1, -2));
        content = column();
        frame.addView(content, new FrameLayout.LayoutParams(-1, -2, Gravity.TOP | Gravity.CENTER_HORIZONTAL));
        frame.addOnLayoutChangeListener((v, a, b, c, d, e, f, g, h) -> {
            int width = Math.min(frame.getWidth(), style.dp(640));
            if (content.getLayoutParams().width != width) {
                content.getLayoutParams().width = width;
                content.requestLayout();
            }
        });
        TextView close = style.action("返回", palette.accent, this::finish);
        close.setId(Ids.TLS_CLOSE);
        content.addView(close);
        content.addView(style.title("准备 HTTPS 明文查看", 24, palette.text), params(12));
        content.addView(style.text("首次使用时完成两步；已准备过可直接返回抓包。", 13, palette.muted), params(6));
        if (!notice.isEmpty()) {
            TextView message = style.text(notice, 13, palette.warning);
            message.setId(Ids.TLS_NOTICE);
            content.addView(message, params(10));
        }
        LinearLayout ca = card("01  安装用户证书",
            "保存本机 CA 后，在手机设置中选择“安装 CA 证书”，并选中保存的文件。私钥始终留在本机。", palette.accent);
        buttonIn(ca, caBusy ? "正在准备证书…" : "生成并保存 CA 证书", 7410, this::prepareAndExport, true, !caBusy);
        buttonIn(ca, "打开手机安全设置", Ids.TLS_SETTINGS, this::openSecuritySettings, false, true);
        TextView caState=style.text(caDetails,12,palette.muted);
        caState.setTextIsSelectable(true);
        ca.addView(caState,params(10));

        LinearLayout root = card("02  准备系统信任",
            "在 Root 管理器中安装适配本机的证书模块并按模块要求操作。已安装模块可跳过；模块安装或证书出现在列表中不代表目标应用已信任。", palette.accent);
        buttonIn(root,"导出单 CA 候选模块",7413,this::exportModule,false,!caBusy);
        root.addView(style.text("本候选仅适配指定版本的 Magisk / 原版 KernelSU，SukiSU Ultra 尚未认证；通常还需要独立进程环境和手动应用。已有其他模块也可能扩大所有用户证书的信任范围。",12,palette.warning),params(10));

        content.addView(style.text("完成后可返回工作台。证书准备仅是前置条件；目标应用是否信任及能否获取明文，需要通过实际连接验证。",13,palette.text),params(18));
        action(advanced ? "收起其他工具" : "其他工具与恢复说明", Ids.TLS_NEXT, () -> {
            advanced=!advanced;restoreY=scroll.getScrollY();build();
        });
        if (advanced) advancedTools();
        setContentView(scroll);
        scroll.requestApplyInsets();
        int y = restoreY;
        scroll.post(() -> scroll.scrollTo(0, y));
    }

    private void advancedTools() {
        card("当前目标",targetSummary(),palette.text).setId(Ids.TLS_TARGET);
        action(probing?"正在只读探测…":"只读设备接管探测（请求 Root）",Ids.TLS_REFRESH,this::runProbe);
        if(probing || readiness.hasValidProbe() || !probeError.isEmpty())
            card("探测结果", probing?"正在读取设备结果…":readiness.statusText()+"\n"+readiness.reasonText()+"\n"+readiness.environmentText()+"\n"+probeError,palette.muted);
        action("打开单域显式代理",7412,()->startActivity(new Intent(this,TlsProxyActivity.class)));
        action("打开固定目标透明实验",7414,()->startActivity(new Intent(this,TlsTransparentActivity.class)));
        card("停止与撤销", "停止抓包不会撤销证书信任。需要撤销时，请在 Root 管理器停用对应模块并重启，再从系统设置删除本机 CA；请勿删除其他证书。目标应用的自定义信任、证书固定或不支持的协议仍可能无法查看明文。",palette.muted);
    }

    private void runProbe() {
        if (probing || destroyed) return;
        probing = true;
        probeError = "";
        restoreY = scroll.getScrollY();
        build();
        probeTask = probeExecutor.submit(() -> {
            TlsReadiness.Snapshot result = TlsReadiness.unavailable();
            String failure = "";
            try {
                java.util.List<String> lines = CaptureService.command(this, "route-probe");
                if (lines.isEmpty() || lines.get(0).length() > 65536)
                    throw new IllegalStateException("missing or oversized report");
                result = TlsReadiness.fromProbe(new org.json.JSONObject(lines.get(0)));
                if (!result.hasValidProbe()) failure = "探测失败：核心返回的报告无效或版本不匹配。";
            } catch (Exception e) {
                // Do not render arbitrary Root command output or treat an error as a capability.
                failure = "探测失败：Root 被拒绝、请求超时或核心不可用。未修改路由，请检查 Root 管理器后重试。";
            }
            final TlsReadiness.Snapshot completed = result;
            final String error = failure;
            if (Thread.currentThread().isInterrupted()) return;
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                probing = false;
                readiness = completed;
                probeError = error;
                restoreY = scroll.getScrollY();
                build();
            });
        });
    }

    @Override protected void onDestroy() {
        destroyed = true;
        if (probeTask != null) probeTask.cancel(true);
        probeExecutor.shutdownNow();
        super.onDestroy();
    }

    private String targetSummary() {
        SharedPreferences prefs = getSharedPreferences("settings", 0);
        int uid = prefs.getInt("uid", -1);
        String pkg = prefs.getString("package", "");
        if (uid < 0) return "未选择单目标 UID · 当前为整机/未指定范围。TLS 首个闭环不支持整机接管。";
        String result = prefs.getString("label", pkg) + "\n" + pkg + "\nUID " + uid;
        if (uid == getApplicationInfo().uid || pkg.equals(getPackageName()))
            return result + "\n目标不可用：禁止选择 NetCap 自身或同 UID，防止回环。";
        try {
            ApplicationInfo app = getPackageManager().getApplicationInfo(pkg, 0);
            if (app.uid != uid) return result + "\n目标身份已变化，请在工作台重新选择。";
            String[] packages = getPackageManager().getPackagesForUid(uid);
            return result + (packages != null && packages.length > 1
                ? "\n共享 UID：" + android.text.TextUtils.join("、", packages)
                : "\n包与 UID 当前匹配；这不代表 TLS 能力已验证。");
        } catch (Exception e) {
            return result + "\n无法核对目标身份：应用可能已卸载、不可见或为隔离进程；请重新选择。";
        }
    }

    private void prepareAndExport() {
        if (caBusy || destroyed) return;
        if (new AndroidTlsCaStore(this).exists()) exportCa();
        else prepareCa(true);
    }

    private void prepareCa(boolean exportWhenReady) {
        if (caBusy || destroyed) return;
        new android.app.AlertDialog.Builder(this).setTitle("生成本机分析 CA？")
            .setMessage("仅用于你拥有或获授权的测试流量。私钥会用 Android Keystore 包装后保存在应用私有区；只导出公开证书。此操作不会安装证书、启用代理或改变系统信任。若已存在则读取，不会覆盖。")
            .setNegativeButton("取消", null)
            .setPositiveButton("生成或读取", (dialog, which) -> {
                caBusy = true;
                probeExecutor.submit(() -> {
                    String details;
                    boolean ready = false;
                    try {
                        AndroidTlsCaStore store = new AndroidTlsCaStore(getApplicationContext());
                        store.create();
                        details = "已保存本机独立 CA。系统与目标信任未验证。\nSHA-256\n" + store.fingerprint();
                        ready = true;
                    } catch (Exception e) {
                        details = "CA 处理失败：密钥存储不可用、证书异常或私有文件不可读。没有覆盖已有 CA，也没有安装证书。请勿通过反复生成替换已被信任的旧证书。";
                    }
                    final String text = details;
                    final boolean canExport = ready;
                    runOnUiThread(() -> {
                        if (destroyed || isFinishing() || isDestroyed()) return;
                        caBusy = false; caDetails = text;
                        restoreY = scroll.getScrollY(); build();
                        if (canExport && exportWhenReady) exportCa();
                    });
                });
                restoreY = scroll.getScrollY(); build();
            }).show();
    }

    private void exportCa() {
        if (caBusy) return;
        if (!new AndroidTlsCaStore(this).exists()) {
            notice = "请先生成或读取本机 CA；导出不会自动安装证书。";
            restoreY = scroll.getScrollY(); build(); return;
        }
        try {
            startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType("application/pkix-cert")
                .putExtra(Intent.EXTRA_TITLE, "NetCap-local-ca.cer"), EXPORT_CA);
        } catch (Exception e) {
            notice = "系统文件保存器不可用；未导出任何私钥或证书。";
            restoreY = scroll.getScrollY(); build();
        }
    }

    private void exportModule() {
        if(caBusy || destroyed)return;
        if(!new AndroidTlsCaStore(this).exists()) {
            notice="请先生成或读取本机 CA；模块只使用该 CA 的公开证书。";restoreY=scroll.getScrollY();build();return;
        }
        new android.app.AlertDialog.Builder(this).setTitle("导出单 CA 实验模块？")
            .setMessage("这是待设备验证的单 CA 候选，仅支持指定版本 Magisk / 原版 KernelSU；SukiSU Ultra 尚未认证。安装后仍需独立进程环境及手动应用，普通共享环境可能拒绝。导出不会安装模块或授予信任；请先核对 ZIP 内说明及撤销方法。")
            .setNegativeButton("取消",null).setPositiveButton("选择保存位置",(d,w)->{
                try {startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("application/zip").putExtra(Intent.EXTRA_TITLE,"NetCap-single-ca-experimental.zip"),EXPORT_MODULE);}
                catch(Exception e){notice="系统文件保存器不可用；未导出模块。";restoreY=scroll.getScrollY();build();}
            }).show();
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if ((request != EXPORT_CA && request != EXPORT_MODULE) || result != RESULT_OK || data == null || data.getData() == null) return;
        final boolean module=request==EXPORT_MODULE;
        final android.net.Uri uri = data.getData();
        probeExecutor.submit(() -> {
            String message;
            try {
                byte[] cert = new AndroidTlsCaStore(getApplicationContext()).publicCertificate();
                byte[] export=module?CaTrustModule.build(cert):cert;
                try (java.io.OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                    if (out == null) throw new java.io.IOException("output unavailable");
                    out.write(export); out.flush();
                }
                message = module?"已导出本机单 CA 实验模块（不含私钥）。本次操作未安装或应用；系统和目标信任仍未验证。请按 ZIP 内说明及撤销步骤操作。":"已导出公开 CA（不含私钥）。本次操作未安装证书，系统和目标信任仍未验证。";
            } catch (Exception e) { message = (module?"模块":"公开证书") + "导出失败，可能留下空或不完整文件；未导出私钥。请核对目标文件后重试。"; }
            final String text = message;
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                notice = text; restoreY = scroll.getScrollY(); build();
            });
        });
    }

    private void openSecuritySettings() {
        try {
            awaitingSettings = true;
            startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
        } catch (Exception e) {
            awaitingSettings = false;
            notice = "无法打开系统安全设置。请手动进入系统设置 → 安全 / 加密与凭据；没有安装或验证证书。";
            restoreY = scroll.getScrollY();
            build();
        }
    }

    @Override protected void onResume() {
        super.onResume();
        if (!palette.id.equals(ThemeUi.palette(this).id)) {
            recreate();
            return;
        }
        if (awaitingSettings) {
            awaitingSettings = false;
            notice = "已从系统设置返回（也可能已取消）。证书安装、指纹、模块与目标信任均未验证；返回不代表授信或实验可成功。";
            restoreY = scroll.getScrollY();
            build();
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("advanced", advanced);
        state.putInt("scroll", scroll.getScrollY());
        state.putBoolean("awaitingSettings", awaitingSettings);
        state.putString("notice", notice);
        super.onSaveInstanceState(state);
    }

    private void buttonIn(LinearLayout parent, String label, int id, Runnable run, boolean filled, boolean enabled) {
        Button button=style.button(label,filled);
        button.setId(id);
        button.setEnabled(enabled);
        button.setPadding(style.dp(12),style.dp(10),style.dp(12),style.dp(10));
        button.setOnClickListener(v->run.run());
        parent.addView(button,params(10));
    }
    private LinearLayout column() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        return box;
    }
    private LinearLayout.LayoutParams params(int top) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = style.dp(top);
        return lp;
    }
    private LinearLayout card(String title, String body, int color) {
        LinearLayout box = column();
        box.setPadding(style.dp(18), style.dp(16), style.dp(18), style.dp(16));
        box.setBackground(style.shape(palette.workspace, 20, true));
        box.addView(style.title(title, 16, color));
        TextView text = style.text(body, 13, palette.muted);
        text.setTextIsSelectable(true);
        box.addView(text, params(8));
        content.addView(box, params(12));
        return box;
    }
    private void action(String label, int id, Runnable run) {
        Button button = style.button(label, false);
        button.setId(id);
        button.setPadding(style.dp(12), style.dp(10), style.dp(12), style.dp(10));
        button.setOnClickListener(v -> run.run());
        content.addView(button, params(12));
    }
}
