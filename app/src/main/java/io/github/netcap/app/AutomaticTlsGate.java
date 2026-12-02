package io.github.netcap.app;

/** Deliberately closed until Android Root end-to-end and failure recovery are verified. */
final class AutomaticTlsGate {
    private AutomaticTlsGate() {}
    static boolean enabled() { return false; }
}
