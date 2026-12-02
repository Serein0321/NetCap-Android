package io.github.netcap.app;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * Package-private, opt-in CONNECT analysis, controlled by the foreground service.
 * Fixed one-host/one-port allowlist. No transparent mode, internal persistence, HTTP parser,
 * h2, QUIC, pinning bypass, mTLS delegation, replay or production session coordination.
 * Listener receives sensitive raw TLS application bytes, not parsed HTTP messages.
 */
final class LoopbackTlsProxy implements Closeable {
    interface Listener {
        /** Synchronous/backpressured callback, immutable copy of at most 8192 bytes. */
        void plaintext(boolean clientToServer, byte[] bytes) throws IOException;
        default void plaintext(long flowId, boolean clientToServer, byte[] bytes) throws IOException {
            plaintext(clientToServer, bytes);
        }
        /** Bounded own-socket evidence; not a target UID or PCAP ownership claim. */
        default void flow(TlsFlowEvent event) throws IOException {}
    }
    private static final int MAX_HEADER = 8192, TIMEOUT = 10000, MAX_FLOWS = 4;
    private final String host;
    private final int port;
    private final LocalCertificateAuthority.Authority authority;
    private final SSLContext upstreamContext;
    private final Listener listener;
    private final java.util.concurrent.atomic.AtomicLong flowIds = new java.util.concurrent.atomic.AtomicLong();
    private final Semaphore permits = new Semaphore(MAX_FLOWS);
    private final Set<Socket> sockets = Collections.newSetFromMap(new ConcurrentHashMap<Socket, Boolean>());
    private final ExecutorService workers = Executors.newFixedThreadPool(MAX_FLOWS * 2);
    private volatile boolean closed;
    private ServerSocket server;
    private Thread acceptor;
    private SSLContext cachedServerContext;
    private Instant cachedUntil = Instant.MIN;

    static boolean validTargetHost(String host) {
        if (host == null || !host.matches("[A-Za-z0-9.-]{1,253}")) return false;
        if (host.matches("[0-9.]+")) {
            String[] octets = host.split("\\.", -1);
            if (octets.length != 4) return false;
            for (String octet : octets)
                if (!octet.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(octet) > 255) return false;
            return true;
        }
        for (String label : host.split("\\.", -1))
            if (!label.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")) return false;
        return true;
    }

    LoopbackTlsProxy(String host, int port, LocalCertificateAuthority.Authority authority,
            Listener listener) throws Exception {
        this(host, port, authority, SSLContext.getDefault(), listener);
    }

    /** Test-only injection point; caller must provide a validating context, never trust-all. */
    LoopbackTlsProxy(String host, int port, LocalCertificateAuthority.Authority authority,
            SSLContext upstreamContext, Listener listener) {
        if (!validTargetHost(host)
                || port < 1 || port > 65535 || authority == null || upstreamContext == null
                || listener == null) throw new IllegalArgumentException("invalid fixed target");
        this.host = host.toLowerCase(Locale.ROOT);
        this.port = port;
        this.authority = authority;
        this.upstreamContext = upstreamContext;
        this.listener = listener;
    }

    synchronized int start() throws IOException {
        if (closed || server != null) throw new IllegalStateException("one-shot proxy lifecycle");
        server = new ServerSocket();
        server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), MAX_FLOWS);
        acceptor = new Thread(this::accept, "tls-connect-prototype");
        acceptor.setDaemon(true);
        acceptor.start();
        return server.getLocalPort();
    }

    private void accept() {
        while (!closed) {
            try {
                Socket client = server.accept();
                client.setSoTimeout(TIMEOUT);
                sockets.add(client);
                if (closed || !permits.tryAcquire()) {
                    forget(client);
                    continue;
                }
                try {
                    workers.execute(() -> {
                        try { connect(client); }
                        catch (Exception ignored) { /* Never log headers, bodies or credentials. */ }
                        finally { forget(client); permits.release(); }
                    });
                } catch (RuntimeException rejected) {
                    permits.release();
                    forget(client);
                }
            } catch (IOException e) {
                if (!closed) close();
                break;
            }
        }
    }

    private void connect(Socket client) throws Exception {
        final long flowId = flowIds.incrementAndGet();
        TlsFlowEvent[] latest = {new TlsFlowEvent(flowId,TlsFlowEvent.Stage.ACCEPTED,TlsFlowEvent.Outcome.NONE,
            host,port,client,null,"","","","")};
        TlsFlowEvent.Outcome outcome=TlsFlowEvent.Outcome.IO_OR_TLS_FAILURE;
        try {
            emit(latest[0]);
            outcome=connect(client,flowId,latest);
        } finally {
            emit(latest[0].terminal(closed ? TlsFlowEvent.Outcome.PROXY_STOPPED : outcome));
        }
    }
    private void emit(TlsFlowEvent event) throws IOException { synchronized(listener) {listener.flow(event);} }
    private TlsFlowEvent.Outcome connect(Socket client,long flowId,TlsFlowEvent[] latest) throws Exception {
        // Read byte-by-byte: do not consume any pipelined TLS ClientHello bytes.
        String header = header(client.getInputStream());
        String[] lines = header.split("\r\n", -1);
        String expected = host + ":" + port;
        String[] request = lines[0].split(" ", -1);
        if (request.length != 3 || !"CONNECT".equals(request[0])
                || !expected.equalsIgnoreCase(request[1]) || !"HTTP/1.1".equals(request[2])) {
            reject(client, "403 Forbidden");
            return TlsFlowEvent.Outcome.CONNECT_REJECTED;
        }
        boolean hostSeen = false;
        for (int i = 1; i < lines.length && !lines[i].isEmpty(); i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0 || lines[i].charAt(0) == ' ' || lines[i].charAt(0) == '\t') {
                reject(client, "400 Bad Request"); return TlsFlowEvent.Outcome.CONNECT_REJECTED;
            }
            String name = lines[i].substring(0, colon);
            if (!name.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]+")) {
                reject(client, "400 Bad Request"); return TlsFlowEvent.Outcome.CONNECT_REJECTED;
            }
            String value = lines[i].substring(colon + 1).trim();
            if ("host".equalsIgnoreCase(name)) {
                if (hostSeen || !expected.equalsIgnoreCase(value)) {
                    reject(client, "400 Bad Request"); return TlsFlowEvent.Outcome.CONNECT_REJECTED;
                }
                hostSeen = true;
            }
            if ("content-length".equalsIgnoreCase(name) || "transfer-encoding".equalsIgnoreCase(name)) {
                reject(client, "400 Bad Request"); return TlsFlowEvent.Outcome.CONNECT_REJECTED;
            }
        }
        if (!hostSeen) { reject(client, "400 Bad Request"); return TlsFlowEvent.Outcome.CONNECT_REJECTED; }
        Socket rawUpstream = new Socket();
        track(rawUpstream);
        SSLSocket upstream = null, downstream = null;
        try {
            rawUpstream.connect(new InetSocketAddress(host, port), TIMEOUT);
            upstream = (SSLSocket) upstreamContext.getSocketFactory()
                .createSocket(rawUpstream, host, port, true);
            track(upstream);
            upstream.setUseClientMode(true);
            configure(upstream, true);
            upstream.startHandshake(); // Chain and HTTPS hostname validation must pass first.
            requireH1(upstream);
            latest[0]=new TlsFlowEvent(flowId,TlsFlowEvent.Stage.UPSTREAM_VERIFIED,TlsFlowEvent.Outcome.NONE,
                host,port,client,rawUpstream,upstream.getSession().getProtocol(),"",alpn(upstream),"");
            emit(latest[0]);
            SSLContext downstreamContext = serverContext();
            client.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            client.getOutputStream().flush();
            downstream = (SSLSocket) downstreamContext.getSocketFactory()
                .createSocket(client, client.getInetAddress().getHostAddress(), client.getPort(), true);
            track(downstream);
            downstream.setUseClientMode(false);
            configure(downstream, false);
            downstream.setHandshakeApplicationProtocolSelector((socket, offered) -> {
                if (offered.contains("http/1.1")) return "http/1.1";
                // Null rejects an explicit ALPN offer with no supported application protocol.
                return null;
            });
            downstream.startHandshake();
            requireH1(downstream);
            latest[0]=new TlsFlowEvent(flowId,TlsFlowEvent.Stage.TLS_READY,TlsFlowEvent.Outcome.NONE,
                host,port,client,rawUpstream,upstream.getSession().getProtocol(),downstream.getSession().getProtocol(),
                alpn(upstream),alpn(downstream));
            emit(latest[0]);
            final SSLSocket up = upstream, down = downstream;
            java.util.concurrent.Future<?> reverse = workers.submit(() -> {
                try { pump(flowId, up, down, false); }
                catch (IOException failure) { forget(up); forget(down); throw new java.io.UncheckedIOException(failure); }
            });
            try {
                pump(flowId, down, up, true);
                reverse.get(TIMEOUT + 1000L, TimeUnit.MILLISECONDS);
            } finally {
                forget(up); forget(down); reverse.cancel(true);
            }
        } finally {
            if (upstream != null) forget(upstream);
            if (downstream != null) forget(downstream);
            forget(rawUpstream);
        }
        return TlsFlowEvent.Outcome.STREAMS_ENDED;
    }
    private static String alpn(SSLSocket socket) {
        String value=socket.getApplicationProtocol(); return value==null?"":value;
    }

    private synchronized SSLContext serverContext() throws Exception {
        if (closed) throw new IOException("proxy closed");
        Instant now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        if (cachedServerContext != null && now.plusSeconds(60).isBefore(cachedUntil))
            return cachedServerContext;
        Instant end = now.plus(Duration.ofDays(1));
        Instant caEnd = authority.certificate().getNotAfter().toInstant();
        if (end.isAfter(caEnd)) end = caEnd;
        if (!end.isAfter(now.plusSeconds(60))) throw new IOException("CA expires too soon");
        LocalCertificateAuthority.Identity identity = authority.issueServer(host, now, Duration.between(now, end));
        KeyStore keys = KeyStore.getInstance(KeyStore.getDefaultType());
        keys.load(null, null);
        char[] password = new char[0];
        keys.setKeyEntry("leaf", identity.privateKey(), password,
            new java.security.cert.Certificate[] {identity.certificate(), authority.certificate()});
        KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(managers.getKeyManagers(), null, new SecureRandom());
        cachedUntil = end;
        cachedServerContext = context; // Publish only after complete success; one fixed-target entry.
        return context;
    }

    private void configure(SSLSocket socket, boolean upstream) throws IOException {
        socket.setSoTimeout(TIMEOUT);
        socket.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setApplicationProtocols(new String[] {"http/1.1"});
        if (upstream) {
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            if (!host.matches("[0-9.]+"))
                parameters.setServerNames(Collections.singletonList(new SNIHostName(host)));
        }
        socket.setSSLParameters(parameters);
    }

    private static void requireH1(SSLSocket socket) throws IOException {
        String protocol = socket.getApplicationProtocol();
        // No ALPN is allowed as legacy H1; never offer/negotiate h2.
        if (protocol != null && !protocol.isEmpty() && !"http/1.1".equals(protocol))
            throw new IOException("unsupported application protocol");
    }

    private void pump(long flowId, SSLSocket source, SSLSocket target, boolean outbound) throws IOException {
        byte[] buffer = new byte[8192];
        InputStream in = source.getInputStream();
        OutputStream out = target.getOutputStream();
        int count;
        while (!closed && (count = in.read(buffer)) != -1) {
            out.write(buffer, 0, count);
            out.flush();
            synchronized (listener) { listener.plaintext(flowId, outbound, java.util.Arrays.copyOf(buffer, count)); }
        }
        if (!closed) target.shutdownOutput();
    }

    private static String header(InputStream in) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int matched = 0;
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT);
        byte[] ending = {13, 10, 13, 10};
        while (bytes.size() < MAX_HEADER) {
            if (System.nanoTime() > deadline) throw new IOException("CONNECT header timeout");
            int value = in.read();
            if (value < 0) throw new IOException("incomplete CONNECT header");
            if (value != 9 && value != 10 && value != 13 && (value < 32 || value > 126))
                throw new IOException("invalid CONNECT header");
            bytes.write(value);
            matched = value == ending[matched] ? matched + 1 : (value == 13 ? 1 : 0);
            if (matched == 4) return new String(bytes.toByteArray(), StandardCharsets.US_ASCII);
        }
        throw new IOException("CONNECT header limit");
    }
    private static void reject(Socket socket, String status) throws IOException {
        socket.getOutputStream().write(("HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
    }
    private void track(Socket socket) throws IOException {
        sockets.add(socket);
        if (closed) { forget(socket); throw new IOException("proxy closed"); }
    }
    private void forget(Socket socket) {
        try { socket.close(); } catch (IOException ignored) { }
        sockets.remove(socket);
    }
    /** Call only off the UI thread and outside listener callbacks, after close(). */
    boolean awaitClosed(long timeoutMillis) throws InterruptedException {
        if(timeoutMillis<0 || timeoutMillis>5000)throw new IllegalArgumentException("bounded shutdown timeout");
        long deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        Thread thread=acceptor;
        if(thread!=null && thread!=Thread.currentThread()) {
            long remaining=deadline-System.nanoTime();
            if(remaining>0)TimeUnit.NANOSECONDS.timedJoin(thread,remaining);
            if(thread.isAlive())return false;
        }
        long remaining=Math.max(0,deadline-System.nanoTime());
        return workers.awaitTermination(remaining,TimeUnit.NANOSECONDS);
    }
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        if (server != null) try { server.close(); } catch (IOException ignored) { }
        for (Socket socket : sockets) forget(socket);
        workers.shutdownNow();
        // Callbacks must be bounded and nonblocking; arbitrary listener code cannot be forcibly stopped.
    }
}
