package io.github.netcap.app;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * Transparent TLS connection engine; no listener, routing, UID attribution or enablement.
 * Parent must supply sockets accepted by its authenticated listener, admit at most FOUR flows,
 * unique session flow IDs, and a separate relay executor with at least four available workers.
 * Parent owns admission, cancellation/drain and recorder lifetime. Call close before draining.
 * Numeric destination and DNS certificate identity are immutable trusted service configuration.
 * Do not construct them from client TLS/SNI, HTTP or unauthenticated intent fields.
 */
final class TransparentTlsConnection implements Closeable {
    static final int TIMEOUT_MILLIS = 10000;
    private final String dnsName;
    private final InetSocketAddress expected;
    private final LocalCertificateAuthority.Authority authority;
    private final SSLContext upstreamContext;
    private final LoopbackTlsProxy.Listener listener;
    private final ExecutorService relayWorkers;
    private final Set<Socket> sockets = Collections.newSetFromMap(new ConcurrentHashMap<Socket, Boolean>());
    private volatile boolean closed;
    private SSLContext cachedContext;
    private Instant cachedUntil = Instant.MIN;

    TransparentTlsConnection(String dnsName, InetSocketAddress expected,
            LocalCertificateAuthority.Authority authority, LoopbackTlsProxy.Listener listener,
            ExecutorService relayWorkers) throws Exception {
        this(dnsName, expected, authority, SSLContext.getDefault(), listener, relayWorkers);
    }
    /** Host fixture injection only; production uses platform CA trust via constructor above. */
    TransparentTlsConnection(String dnsName, InetSocketAddress expected,
            LocalCertificateAuthority.Authority authority, SSLContext upstreamContext,
            LoopbackTlsProxy.Listener listener, ExecutorService relayWorkers) {
        if (!LoopbackTlsProxy.validTargetHost(dnsName) || dnsName.matches("[0-9.]+")
                || !eligible(expected) || authority == null || upstreamContext == null
                || listener == null || relayWorkers == null)
            throw new IllegalArgumentException("fixed DNS identity and numeric IPv4 destination required");
        this.dnsName = dnsName.toLowerCase(Locale.ROOT);
        this.expected = expected;
        this.authority = authority;
        this.upstreamContext = upstreamContext;
        this.listener = listener;
        this.relayWorkers = relayWorkers;
    }
    static boolean eligible(InetSocketAddress endpoint) {
        if (endpoint == null || endpoint.isUnresolved() || endpoint.getPort() < 1
                || !(endpoint.getAddress() instanceof Inet4Address)) return false;
        byte[] address = endpoint.getAddress().getAddress();
        int first = address[0] & 255;
        return first != 0 && first != 127 && first < 224;
    }
    /** Takes ownership even when original-destination capture or validation fails. */
    void handleAccepted(Socket accepted, long flowId) throws Exception {
        try { handle(accepted, flowId, TransparentTlsNative.capture(accepted)); }
        finally { forget(accepted); }
    }
    /** Opaque native capture is bound to this Socket; it is never UID or redirect attribution. */
    void handle(Socket accepted, long flowId, TransparentTlsNative.OriginalDestination captured) throws Exception {
        if (accepted == null) throw new IllegalArgumentException("accepted socket required");
        TlsFlowEvent latest = null;
        TlsFlowEvent.Outcome outcome = TlsFlowEvent.Outcome.IO_OR_TLS_FAILURE;
        Socket raw = null;
        SSLSocket up = null, down = null;
        Future<?> reverse = null;
        try {
            track(accepted);
            if (flowId <= 0 || captured == null || !accepted.isConnected() || accepted.isClosed())
                throw new IOException("invalid accepted flow");
            InetSocketAddress original = captured.forSocket(accepted);
            if (!eligible(original) || !expected.equals(original)
                    || original.equals(accepted.getLocalSocketAddress()))
                throw new IOException("original destination does not match fixed target");
            accepted.setSoTimeout(TIMEOUT_MILLIS);
            latest = event(flowId, TlsFlowEvent.Stage.ACCEPTED, accepted, null, null, null);
            emit(latest);
            raw = new Socket(); track(raw);
            // Connect only to the captured/allowlisted numeric address: no second DNS resolution.
            raw.connect(expected, TIMEOUT_MILLIS);
            up = (SSLSocket) upstreamContext.getSocketFactory().createSocket(raw, dnsName, expected.getPort(), true);
            track(up); up.setUseClientMode(true); configure(up, true);
            up.startHandshake(); requireH1(up);
            latest = event(flowId, TlsFlowEvent.Stage.UPSTREAM_VERIFIED, accepted, raw, up, null);
            emit(latest);
            // The first downstream bytes are a TLS handshake. No CONNECT read or HTTP 200 write.
            down = (SSLSocket) serverContext().getSocketFactory().createSocket(accepted,
                accepted.getInetAddress().getHostAddress(), accepted.getPort(), true);
            track(down); down.setUseClientMode(false); configure(down, false);
            down.setHandshakeApplicationProtocolSelector((socket, offered) ->
                offered.contains("http/1.1") ? "http/1.1" : null);
            down.startHandshake(); requireH1(down);
            latest = event(flowId, TlsFlowEvent.Stage.TLS_READY, accepted, raw, up, down);
            emit(latest);
            final SSLSocket upstream = up, downstream = down;
            reverse = relayWorkers.submit(() -> {
                try { pump(flowId, upstream, downstream, false); }
                catch (IOException failure) {
                    forget(upstream); forget(downstream);
                    throw new java.io.UncheckedIOException(failure);
                }
            });
            pump(flowId, down, up, true);
            reverse.get(TIMEOUT_MILLIS + 1000L, TimeUnit.MILLISECONDS);
            outcome = TlsFlowEvent.Outcome.STREAMS_ENDED;
        } finally {
            forget(up); forget(down); forget(raw); forget(accepted);
            if (reverse != null) reverse.cancel(true);
            if (latest != null) emit(latest.terminal(closed ? TlsFlowEvent.Outcome.PROXY_STOPPED : outcome));
        }
    }
    private TlsFlowEvent event(long id, TlsFlowEvent.Stage stage, Socket accepted, Socket raw,
            SSLSocket up, SSLSocket down) {
        return new TlsFlowEvent(id, stage, TlsFlowEvent.Outcome.NONE, dnsName, expected.getPort(), accepted, raw,
            up == null ? "" : up.getSession().getProtocol(), down == null ? "" : down.getSession().getProtocol(),
            up == null ? "" : alpn(up), down == null ? "" : alpn(down));
    }
    private void emit(TlsFlowEvent event) throws IOException { synchronized (listener) { listener.flow(event); } }
    private void configure(SSLSocket socket, boolean upstream) throws IOException {
        socket.setSoTimeout(TIMEOUT_MILLIS);
        socket.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        SSLParameters params = socket.getSSLParameters();
        params.setApplicationProtocols(new String[] {"http/1.1"});
        if (upstream) {
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(Collections.singletonList(new SNIHostName(dnsName)));
        }
        socket.setSSLParameters(params);
    }
    private static String alpn(SSLSocket socket) {
        String value = socket.getApplicationProtocol(); return value == null ? "" : value;
    }
    private static void requireH1(SSLSocket socket) throws IOException {
        String protocol = alpn(socket);
        if (!protocol.isEmpty() && !"http/1.1".equals(protocol)) throw new IOException("H1 required");
    }
    private synchronized SSLContext serverContext() throws Exception {
        if (closed) throw new IOException("transparent engine closed");
        Instant now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        authority.certificate().checkValidity(java.util.Date.from(now));
        if (cachedContext != null && now.plusSeconds(60).isBefore(cachedUntil)) return cachedContext;
        Instant end = now.plus(Duration.ofDays(1));
        Instant caEnd = authority.certificate().getNotAfter().toInstant();
        if (end.isAfter(caEnd)) end = caEnd;
        if (!end.isAfter(now.plusSeconds(60))) throw new IOException("CA expires too soon");
        LocalCertificateAuthority.Identity identity = authority.issueServer(dnsName, now, Duration.between(now, end));
        KeyStore keys = KeyStore.getInstance(KeyStore.getDefaultType()); keys.load(null, null);
        keys.setKeyEntry("leaf", identity.privateKey(), new char[0],
            new java.security.cert.Certificate[] {identity.certificate(), authority.certificate()});
        KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, new char[0]);
        SSLContext context = SSLContext.getInstance("TLS"); context.init(managers.getKeyManagers(), null, null);
        cachedUntil = end; cachedContext = context; return context;
    }
    private void pump(long id, SSLSocket source, SSLSocket target, boolean outbound) throws IOException {
        byte[] buffer = new byte[8192];
        try {
            InputStream in = source.getInputStream(); OutputStream out = target.getOutputStream(); int count;
            while (!closed && (count = in.read(buffer)) != -1) {
                out.write(buffer, 0, count); out.flush();
                synchronized (listener) { listener.plaintext(id, outbound, java.util.Arrays.copyOf(buffer, count)); }
            }
            if (!closed) target.shutdownOutput();
        } finally { java.util.Arrays.fill(buffer, (byte) 0); }
    }
    private void track(Socket socket) throws IOException {
        sockets.add(socket);
        if (closed) { forget(socket); throw new IOException("transparent engine closed"); }
    }
    private void forget(Socket socket) {
        if (socket == null) return;
        try { socket.close(); } catch (IOException ignored) {}
        sockets.remove(socket);
    }
    @Override public synchronized void close() {
        closed = true;
        for (Socket socket : sockets) forget(socket);
        // Executor and flow-admission permits belong to parent; drain them before closing recorder.
    }
}
