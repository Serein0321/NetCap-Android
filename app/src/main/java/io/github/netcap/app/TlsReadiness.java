package io.github.netcap.app;

import org.json.JSONObject;

/** A deliberately fail-closed UI view of the Root route capability probe. */
final class TlsReadiness {
    private TlsReadiness() {}

    static final class Snapshot {
        private final boolean validProbe;
        private final boolean routeVerified;
        private final String reason;
        private final String environment;

        private Snapshot(boolean validProbe, boolean routeVerified, String reason, String environment) {
            this.validProbe = validProbe;
            this.routeVerified = routeVerified;
            this.reason = reason;
            this.environment = environment;
        }

        boolean canStart() {
            // A route probe cannot establish a TLS backend, installed CA, or real target trust.
            // Wire to a versioned end-to-end verification record before ever enabling a start action.
            return false;
        }

        String statusText() {
            if (!validProbe) return "尚未获得有效的设备接管诊断";
            return routeVerified ? "接管能力报告待复核 · TLS 尚未就绪"
                                 : "仅完成接管探测 · TLS 尚未就绪";
        }

        String reasonText() {
            return reason;
        }

        String environmentText() {
            return environment;
        }

        boolean hasValidProbe() {
            return validProbe;
        }
    }

    static Snapshot unavailable() {
        return new Snapshot(false, false, "尚未运行设备能力检测；Root 透明接管未开放。显式代理实验有独立入口，不代表接管能力已验证。", "设备状态未验证");
    }

    static Snapshot fromProbe(JSONObject report) {
        if (report == null || !"route-capabilities".equals(report.optString("event"))
            || report.optInt("schemaVersion", -1) != 1 || !report.has("supported")
            || !report.has("checks") || !(report.opt("checks") instanceof JSONObject))
            return unavailable();
        JSONObject checks = report.optJSONObject("checks");
        String root = checks.optString("root", "unknown");
        String selinux = checks.optString("selinux", "unknown");
        if (!"observed".equals(root) && !"absent".equals(root)) return unavailable();
        if (!"enforcing".equals(selinux) && !"permissive".equals(selinux)
            && !"unknown".equals(selinux)) return unavailable();
        String mode = report.optString("mode", "");
        boolean routeVerified = report.optBoolean("supported", false)
            && !"probe-only".equals(mode);
        String reason = "probe-only".equals(mode)
            ? "此检测只读取接管环境，不会修改路由、安装 CA 或启动代理；显式代理实验需单独授权启动。"
            : "仅有路由报告不能证明 HTTPS 解密就绪；缺少受信任的 CA、已验证的双端 TLS 与会话控制。";
        return new Snapshot(true, routeVerified, reason,
            "Root：" + ("observed".equals(root) ? "已观察" : "未观察")
                + " · SELinux：" + selinux);
    }
}
