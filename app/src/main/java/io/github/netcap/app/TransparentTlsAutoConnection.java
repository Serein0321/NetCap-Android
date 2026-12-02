package io.github.netcap.app;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;

/** Automatic per-connection classifier, isolated until a safe route/lifecycle is integrated.
 * Scope/UID provenance must be established by the caller, not by original-destination lookup.
 * Unsupported ClientHellos are relayed without decryption and without recording plaintext.
 */
final class TransparentTlsAutoConnection implements Closeable {
    interface Inspector { TlsClientHelloInspector.Result inspect(Socket accepted) throws IOException; }
    enum Disposition { BYPASSED, DECRYPTION_ATTEMPTED }
    interface Observer { void selected(long flowId, Disposition value); }
    private final LocalCertificateAuthority.Authority authority;
    private final SSLContext trust;
    private final LoopbackTlsProxy.Listener sink;
    private final ExecutorService relays;
    private final Inspector inspector;
    private final Observer observer;
    private final Set<Socket> sockets = Collections.newSetFromMap(new ConcurrentHashMap<Socket, Boolean>());
    private final Set<TransparentTlsConnection> engines = Collections.newSetFromMap(new ConcurrentHashMap<TransparentTlsConnection, Boolean>());
    private volatile boolean closed;

    TransparentTlsAutoConnection(LocalCertificateAuthority.Authority authority,
            LoopbackTlsProxy.Listener sink, ExecutorService relays, Observer observer) throws Exception {
        this(authority, SSLContext.getDefault(), sink, relays, observer, TransparentTlsNative::inspectClientHello);
    }
    /** Host fixture may supply a private upstream trust store and non-consuming inspector. */
    TransparentTlsAutoConnection(LocalCertificateAuthority.Authority authority, SSLContext trust,
            LoopbackTlsProxy.Listener sink, ExecutorService relays, Observer observer, Inspector inspector) {
        if (authority == null || trust == null || sink == null || relays == null || observer == null || inspector == null)
            throw new IllegalArgumentException("automatic flow dependencies required");
        this.authority = authority; this.trust = trust; this.sink = sink; this.relays = relays;
        this.observer = observer; this.inspector = inspector;
    }
    void handleAccepted(Socket accepted, long id) throws Exception {
        handle(accepted, id, TransparentTlsNative.capture(accepted));
    }
    void handle(Socket accepted, long id, TransparentTlsNative.OriginalDestination captured) throws Exception {
        Socket upstream = null; Future<?> reverse = null; TransparentTlsConnection engine = null;
        try {
            if (accepted == null || id <= 0 || captured == null || !accepted.isConnected() || accepted.isClosed())
                throw new IOException("invalid accepted flow");
            track(accepted);
            InetSocketAddress destination = captured.forSocket(accepted);
            if (!TransparentTlsConnection.eligible(destination) || destination.equals(accepted.getLocalSocketAddress()))
                throw new IOException("invalid original destination");
            accepted.setSoTimeout(TransparentTlsConnection.TIMEOUT_MILLIS);
            TlsClientHelloInspector.Result hello = inspector.inspect(accepted);
            if (hello == null) throw new IOException("inspector unavailable");
            if (hello.decision == TlsClientHelloInspector.Decision.CANDIDATE) {
                observer.selected(id, Disposition.DECRYPTION_ATTEMPTED);
                // SNI is used only alongside the real original destination and a successful upstream
                // certificate/hostname verification in TransparentTlsConnection. No DNS redirection.
                engine = new TransparentTlsConnection(hello.host, destination, authority, trust, sink, relays);
                engines.add(engine);
                if (closed) throw new IOException("closed");
                engine.handle(accepted, id, captured);
                return;
            }
            observer.selected(id, Disposition.BYPASSED);
            upstream = new Socket(); track(upstream);
            upstream.connect(destination, TransparentTlsConnection.TIMEOUT_MILLIS);
            upstream.setSoTimeout(TransparentTlsConnection.TIMEOUT_MILLIS);
            final Socket target = upstream, downstream = accepted;
            reverse = relays.submit(() -> {
                try { pipe(target, downstream); }
                catch (IOException failure) { closeSocket(target); closeSocket(downstream); }
            });
            pipe(accepted, upstream);
            reverse.get(TransparentTlsConnection.TIMEOUT_MILLIS + 1000L, TimeUnit.MILLISECONDS);
        } finally {
            if (reverse != null) reverse.cancel(true);
            if (engine != null) { engine.close(); engines.remove(engine); }
            closeSocket(upstream); closeSocket(accepted);
        }
    }
    private void pipe(Socket source, Socket target) throws IOException {
        byte[] buffer = new byte[8192];
        try {
            InputStream input = source.getInputStream(); OutputStream output = target.getOutputStream();
            int n; while (!closed && (n = input.read(buffer)) != -1) { output.write(buffer, 0, n); output.flush(); }
            if (!closed) target.shutdownOutput();
        } finally { java.util.Arrays.fill(buffer, (byte) 0); }
    }
    private void track(Socket socket) throws IOException {
        sockets.add(socket); if (closed) { closeSocket(socket); throw new IOException("closed"); }
    }
    private void closeSocket(Socket socket) {
        if (socket == null) return;
        try { socket.close(); } catch (IOException ignored) {} sockets.remove(socket);
    }
    @Override public void close() {
        closed = true;
        for (TransparentTlsConnection engine : engines) engine.close();
        for (Socket socket : sockets) closeSocket(socket);
    }
}
