package io.github.netcap.app;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Host-only checks. Private test roots are trusted only in local SSLContexts. */
public final class LoopbackTlsProxyChecks {
    private static int checks;
    private static void check(boolean ok, String message) {
        checks++;
        if (!ok) throw new AssertionError(message);
    }
    static SSLContext trusted(LocalCertificateAuthority.Authority ca) throws Exception {
        KeyStore roots = KeyStore.getInstance(KeyStore.getDefaultType());
        roots.load(null, null);
        roots.setCertificateEntry("test-ca", ca.certificate());
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(roots);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, tm.getTrustManagers(), null);
        return context;
    }
    static SSLContext server(LocalCertificateAuthority.Authority ca, String name) throws Exception {
        LocalCertificateAuthority.Identity leaf = ca.issueServer(name, Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS), Duration.ofHours(1));
        KeyStore keys = KeyStore.getInstance(KeyStore.getDefaultType());
        keys.load(null, null);
        keys.setKeyEntry("leaf", leaf.privateKey(), new char[0],
            new java.security.cert.Certificate[] {leaf.certificate(), ca.certificate()});
        KeyManagerFactory km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(keys, new char[0]);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(km.getKeyManagers(), null, null);
        return context;
    }
    static String response(Socket socket) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int match = 0;
        byte[] end = {13, 10, 13, 10};
        while (bytes.size() < 8192) {
            int v = socket.getInputStream().read();
            if (v < 0) break;
            bytes.write(v);
            match = v == end[match] ? match + 1 : (v == 13 ? 1 : 0);
            if (match == 4) break;
        }
        return new String(bytes.toByteArray(), StandardCharsets.US_ASCII);
    }
    static Socket connect(int proxyPort, String request) throws Exception {
        Socket socket = new Socket("127.0.0.1", proxyPort);
        socket.setSoTimeout(15000);
        socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
        return socket;
    }
    static String request(String host, int port) {
        return "CONNECT " + host + ":" + port + " HTTP/1.1\r\nHost: " + host + ":" + port + "\r\n\r\n";
    }
    public static void main(String[] args) throws Exception {
        LocalCertificateAuthority.Authority ca = LocalCertificateAuthority.create("TestProxyCA", Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS), Duration.ofDays(1));
        LocalCertificateAuthority.Authority upstreamCa = LocalCertificateAuthority.create("TestUpstreamCA", Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS), Duration.ofDays(1));
        SSLContext client = trusted(ca);
        SSLContext upstreamTrust = trusted(upstreamCa);
        java.util.concurrent.atomic.AtomicInteger captured = new java.util.concurrent.atomic.AtomicInteger();
        java.util.List<TlsFlowEvent> events=java.util.Collections.synchronizedList(new java.util.ArrayList<TlsFlowEvent>());
        try (SSLServerSocket origin = (SSLServerSocket) server(upstreamCa, "localhost").getServerSocketFactory()
                .createServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))) {
            origin.setSoTimeout(15000);
            ExecutorService service = Executors.newSingleThreadExecutor();
            Future<?> task = service.submit(() -> {
                try (SSLSocket socket = (SSLSocket) origin.accept()) {
                    socket.setSoTimeout(15000);
                    SSLParameters params = socket.getSSLParameters();
                    params.setApplicationProtocols(new String[] {"http/1.1"});
                    socket.setSSLParameters(params);
                    socket.startHandshake();
                    String head = response(socket);
                    if (!head.startsWith("GET / HTTP/1.1")) throw new IOException("request missing");
                    socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().flush();
                    socket.shutdownOutput();
                } catch (Exception e) { throw new RuntimeException(e); }
            });
            java.util.concurrent.atomic.AtomicReference<java.util.concurrent.CountDownLatch> acceptedLatch=new java.util.concurrent.atomic.AtomicReference<>();
            try (LoopbackTlsProxy proxy = new LoopbackTlsProxy("localhost", origin.getLocalPort(), ca, upstreamTrust,
                    new LoopbackTlsProxy.Listener() {
                        public void plaintext(boolean outbound, byte[] bytes) throws IOException {
                            if (bytes.length > 8192) throw new IOException("callback limit");
                            captured.addAndGet(bytes.length);
                        }
                        public void flow(TlsFlowEvent event) throws IOException {
                            events.add(TlsFlowEvent.decode(event.encode()));
                            java.util.concurrent.CountDownLatch latch=acceptedLatch.get();
                            if(latch!=null&&event.stage==TlsFlowEvent.Stage.ACCEPTED)latch.countDown();
                        }
                    })) {
                int port = proxy.start();
                check(port > 0, "ephemeral port");
                try (Socket bad = connect(port, request("example.com", origin.getLocalPort()))) {
                    check(response(bad).startsWith("HTTP/1.1 403"), "deny non-allowlisted host");
                }
                try (Socket bad = connect(port, "CONNECT localhost:" + origin.getLocalPort() + " HTTP/1.1\r\nHost: localhost:" + origin.getLocalPort() + "\r\nContent-Length: 0\r\n\r\n")) {
                    check(response(bad).startsWith("HTTP/1.1 400"), "deny CONNECT body framing");
                }
                try (Socket raw = connect(port, request("localhost", origin.getLocalPort()))) {
                    check(response(raw).startsWith("HTTP/1.1 200"), "CONNECT only after verified upstream");
                    try (SSLSocket tls = (SSLSocket) client.getSocketFactory().createSocket(raw, "localhost", origin.getLocalPort(), true)) {
                        SSLParameters params = tls.getSSLParameters();
                        params.setEndpointIdentificationAlgorithm("HTTPS");
                        params.setApplicationProtocols(new String[] {"http/1.1"});
                        tls.setSSLParameters(params);
                        tls.startHandshake();
                        check("http/1.1".equals(tls.getApplicationProtocol()), "H1 ALPN");
                        tls.getOutputStream().write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        tls.getOutputStream().flush();
                        ByteArrayOutputStream received = new ByteArrayOutputStream();
                        byte[] buffer = new byte[128];
                        int n;
                        while ((n = tls.getInputStream().read(buffer)) != -1) received.write(buffer, 0, n);
                        check(received.toString("US-ASCII").endsWith("hello"), "stream response");
                    }
                }
                task.get(20, TimeUnit.SECONDS);
                check(captured.get() > 5, "plaintext callback");
                TlsFlowEvent ready=null; boolean denied=false;
                synchronized(events) {
                    for(TlsFlowEvent event:events) {
                        if(event.stage==TlsFlowEvent.Stage.TLS_READY)ready=event;
                        if(event.outcome==TlsFlowEvent.Outcome.CONNECT_REJECTED)denied=true;
                    }
                }
                check(ready!=null,"both handshakes create TLS_READY evidence");
                check(ready.clientPort>0 && ready.listenerPort==port && ready.upstreamLocalPort>0
                    && ready.upstreamRemotePort==origin.getLocalPort(),"socket evidence has actual distinct TCP leg ports");
                check("127.0.0.1".equals(ready.clientAddress) && "127.0.0.1".equals(ready.upstreamRemoteAddress),"numeric endpoints not DNS guesses");
                check(!ready.upstreamTls.isEmpty() && !ready.downstreamTls.isEmpty()
                    && "http/1.1".equals(ready.downstreamAlpn),"verified TLS properties preserved");
                check(denied,"policy rejection has distinct terminal outcome");
                check(ready.display().contains("未与 PCAP 匹配"),"evidence never claims packet attribution");
                byte[] encoded=ready.encode(); byte[] trailing=java.util.Arrays.copyOf(encoded,encoded.length+1);
                boolean rejectedTrailing=false;
                try {TlsFlowEvent.decode(trailing);}catch(IOException expected){rejectedTrailing=true;}
                check(rejectedTrailing,"flow schema rejects trailing data");
                java.util.concurrent.CountDownLatch idleAccepted=new java.util.concurrent.CountDownLatch(1);acceptedLatch.set(idleAccepted);
                try (Socket idle = new Socket("127.0.0.1", port)) {
                    idle.setSoTimeout(2000);
                    check(idleAccepted.await(2,java.util.concurrent.TimeUnit.SECONDS),"idle accepted evidence observed before stop");
                    proxy.close();
                    check(proxy.awaitClosed(2000),"stop drains acceptor and workers");
                    boolean stopEvent=false;
                    for(TlsFlowEvent event:events)if(event.outcome==TlsFlowEvent.Outcome.PROXY_STOPPED)stopEvent=true;
                    check(stopEvent,"stop preserves terminal evidence before recorder footer");
                    boolean cancelled;
                    try { cancelled=idle.getInputStream().read()==-1; }
                    catch(java.net.SocketException reset) {cancelled=true;}
                    check(cancelled, "close cancels active socket");
                }
                boolean refused = false;
                try (Socket ignored = new Socket("127.0.0.1", port)) { }
                catch (IOException expected) { refused = true; }
                check(refused, "listener closed");
            } finally { service.shutdownNow(); }
        }
        for (String invalid : new String[] {"K.example", "-.example", "a-.example", "a..b", "example.", "256.1.1.1", "01.2.3.4"})
            check(!LoopbackTlsProxy.validTargetHost(invalid), "invalid raw target rejected: " + invalid);
        check(LoopbackTlsProxy.validTargetHost("LOCALHOST"), "ASCII case accepted");
        try (LoopbackTlsProxy cached = new LoopbackTlsProxy("localhost", 443, ca, (d, b) -> { })) {
            java.lang.reflect.Method method = LoopbackTlsProxy.class.getDeclaredMethod("serverContext");
            method.setAccessible(true);
            Object first = method.invoke(cached);
            check(first == method.invoke(cached), "fixed target SSLContext reused");
            java.lang.reflect.Field until = LoopbackTlsProxy.class.getDeclaredField("cachedUntil");
            until.setAccessible(true);
            check(!((Instant) until.get(cached)).isAfter(ca.certificate().getNotAfter().toInstant()), "cache certificate bounded by CA");
        }
        alpnAndFlowIds(ca, upstreamCa);
        limits(ca);
        blockedListenerDrain(ca);
        negativeUpstream(ca, upstreamCa, SSLContext.getDefault(), "localhost", "unknown upstream CA");
        negativeUpstream(ca, upstreamCa, upstreamTrust, "wrong.invalid", "hostname mismatch");
        System.out.println("Loopback TLS proxy checks passed: " + checks);
    }
    static void blockedListenerDrain(LocalCertificateAuthority.Authority ca) throws Exception {
        java.util.concurrent.CountDownLatch entered=new java.util.concurrent.CountDownLatch(1),release=new java.util.concurrent.CountDownLatch(1);
        LoopbackTlsProxy proxy=new LoopbackTlsProxy("localhost",443,ca,new LoopbackTlsProxy.Listener(){
            public void plaintext(boolean d,byte[] b){}
            public void flow(TlsFlowEvent event){
                if(event.stage!=TlsFlowEvent.Stage.ACCEPTED)return;
                entered.countDown();boolean interrupted=false;
                while(true){try{release.await();break;}catch(InterruptedException expected){interrupted=true;}}
                if(interrupted)Thread.currentThread().interrupt();
            }
        });
        try(java.net.Socket idle=new java.net.Socket("127.0.0.1",proxy.start())) {
            check(entered.await(2,TimeUnit.SECONDS),"blocked callback entered");proxy.close();
            long began=System.nanoTime();
            check(!proxy.awaitClosed(50),"uncooperative callback does not claim drained");
            check(System.nanoTime()-began<TimeUnit.SECONDS.toNanos(1),"shutdown wait remains bounded");
        } finally {release.countDown();proxy.close();check(proxy.awaitClosed(2000),"released callback eventually drains");}
    }
    static void alpnAndFlowIds(LocalCertificateAuthority.Authority ca,
            LocalCertificateAuthority.Authority upstreamCa) throws Exception {
        ExecutorService service = Executors.newSingleThreadExecutor();
        java.util.Set<Long> ids = java.util.Collections.synchronizedSet(new java.util.HashSet<Long>());
        try (SSLServerSocket origin = (SSLServerSocket) server(upstreamCa, "localhost").getServerSocketFactory()
                .createServerSocket(0, 4, InetAddress.getByName("127.0.0.1"));
             LoopbackTlsProxy proxy = new LoopbackTlsProxy("localhost", origin.getLocalPort(), ca, trusted(upstreamCa),
                new LoopbackTlsProxy.Listener() {
                    public void plaintext(boolean direction, byte[] bytes) throws IOException {
                        throw new IOException("flow id missing");
                    }
                    public void plaintext(long id, boolean direction, byte[] bytes) { ids.add(id); }
                })) {
            Future<?> originTask = service.submit(() -> {
                for (int i = 0; i < 3; i++) {
                    try (SSLSocket peer = (SSLSocket) origin.accept()) {
                        peer.setSoTimeout(10000); peer.startHandshake();
                        int value = peer.getInputStream().read();
                        if (value >= 0) { peer.getOutputStream().write(value); peer.getOutputStream().flush(); }
                    } catch (IOException ignored) { }
                }
            });
            int port = proxy.start();
            for (int i = 0; i < 3; i++) {
                try (Socket raw = connect(port, request("localhost", origin.getLocalPort()))) {
                    check(response(raw).startsWith("HTTP/1.1 200"), "ALPN test upstream verified");
                    try (SSLSocket tls = (SSLSocket) trusted(ca).getSocketFactory().createSocket(raw, "localhost", origin.getLocalPort(), true)) {
                        SSLParameters params = tls.getSSLParameters();
                        params.setEndpointIdentificationAlgorithm("HTTPS");
                        params.setApplicationProtocols(new String[] {i == 0 ? "h2" : "http/1.1"});
                        tls.setSSLParameters(params);
                        if (i == 0) {
                            boolean rejected = false;
                            try { tls.startHandshake(); } catch (SSLException | java.net.SocketException expected) { rejected = true; }
                            check(rejected, "h2-only downstream rejected");
                        } else {
                            tls.startHandshake();
                            tls.getOutputStream().write(65 + i); tls.getOutputStream().flush();
                            check(tls.getInputStream().read() == 65 + i, "flow roundtrip");
                        }
                    }
                }
            }
            originTask.get(20, TimeUnit.SECONDS);
            check(ids.size() == 2 && !ids.contains(0L), "distinct positive flow IDs for two accepted flows");
        } finally { service.shutdownNow(); }
    }

    static void limits(LocalCertificateAuthority.Authority ca) throws Exception {
        try (LoopbackTlsProxy proxy = new LoopbackTlsProxy("localhost", 443, ca, (d, b) -> { })) {
            int port = proxy.start();
            boolean restartDenied = false;
            try { proxy.start(); } catch (IllegalStateException expected) { restartDenied = true; }
            check(restartDenied, "one shot start");
            try (Socket big = connect(port, "CONNECT localhost:443 HTTP/1.1\r\nX-Pad: " + new String(new char[8300]).replace('\0', 'a'))) {
                boolean rejected;
                try { rejected = big.getInputStream().read() == -1; }
                catch (java.net.SocketException expected) { rejected = true; }
                check(rejected, "header byte limit");
            }
            try (Socket missing = connect(port, "CONNECT localhost:443 HTTP/1.1\r\n\r\n")) {
                check(response(missing).startsWith("HTTP/1.1 400"), "host header required");
            }
            try (Socket otherPort = connect(port, request("localhost", 444))) {
                check(response(otherPort).startsWith("HTTP/1.1 403"), "fixed port allowlist");
            }
            Socket[] waiting = new Socket[5];
            try {
                for (int i = 0; i < waiting.length; i++) {
                    waiting[i] = new Socket("127.0.0.1", port);
                    waiting[i].setSoTimeout(2000);
                }
                check(waiting[4].getInputStream().read() == -1, "fifth simultaneous client rejected");
            } finally {
                for (Socket socket : waiting) if (socket != null) socket.close();
            }
        }
    }

    static void negativeUpstream(LocalCertificateAuthority.Authority proxyCa,
            LocalCertificateAuthority.Authority originCa, SSLContext trust, String certificateHost, String label) throws Exception {
        ExecutorService service = Executors.newSingleThreadExecutor();
        try (SSLServerSocket origin = (SSLServerSocket) server(originCa, certificateHost).getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
             LoopbackTlsProxy proxy = new LoopbackTlsProxy("localhost", origin.getLocalPort(), proxyCa, trust, (d, b) -> {
                 throw new IOException("must not capture failed upstream");
             })) {
            origin.setSoTimeout(10000);
            Future<?> task = service.submit(() -> {
                try (SSLSocket peer = (SSLSocket) origin.accept()) { peer.setSoTimeout(10000); peer.startHandshake(); }
                catch (IOException expected) { }
            });
            try (Socket socket = connect(proxy.start(), request("localhost", origin.getLocalPort()))) {
                check(!response(socket).startsWith("HTTP/1.1 200"), label);
            }
            task.get(15, TimeUnit.SECONDS);
        } finally { service.shutdownNow(); }
    }
}
