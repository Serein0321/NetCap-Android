package io.github.netcap.app;

import org.json.JSONObject;

/** Host-only regression for the deliberately fail-closed TLS start gate. */
public final class TlsReadinessChecks {
    private static int count;
    private static void require(boolean condition, String message) {
        count++;
        if (!condition) throw new AssertionError(message);
    }

    private static JSONObject probe(boolean supported, String mode, String root, String selinux) throws Exception {
        return new JSONObject().put("event", "route-capabilities")
            .put("schemaVersion", 1).put("supported", supported).put("mode", mode)
            .put("checks", new JSONObject().put("root", root).put("selinux", selinux));
    }

    public static void main(String[] args) throws Exception {
        TlsReadiness.Snapshot missing = TlsReadiness.unavailable();
        require(!missing.canStart() && !missing.hasValidProbe(), "missing probe is blocked");
        require(!TlsReadiness.fromProbe(null).canStart(), "null is blocked");
        require(!TlsReadiness.fromProbe(new JSONObject().put("supported", true)).hasValidProbe(),
            "wrong event is rejected");
        JSONObject valid = probe(false, "probe-only", "observed", "enforcing");
        TlsReadiness.Snapshot inspected = TlsReadiness.fromProbe(valid);
        require(inspected.hasValidProbe(), "report shape accepted");
        require(!inspected.canStart() && inspected.statusText().contains("尚未就绪"),
            "probe is not TLS readiness");
        require(inspected.environmentText().contains("enforcing"), "environment shown");
        JSONObject forged = probe(true, "live", "observed", "enforcing");
        require(!TlsReadiness.fromProbe(forged).canStart(),
            "even claiming routing is insufficient without CA and verified TLS");
        JSONObject legacy = probe(false, "probe-only", "observed", "enforcing").put("schemaVersion", 2);
        require(!TlsReadiness.fromProbe(legacy).hasValidProbe(), "unknown protocol version is rejected");
        JSONObject malformed = probe(false, "probe-only", "root", "unknown");
        require(!TlsReadiness.fromProbe(malformed).hasValidProbe(), "unknown root enum is rejected");
        require(!TlsReadiness.fromProbe(valid.put("checks", "spoof")).hasValidProbe(),
            "invalid check payload rejected");
        System.out.println("TLS readiness checks passed: " + count);
    }
}
