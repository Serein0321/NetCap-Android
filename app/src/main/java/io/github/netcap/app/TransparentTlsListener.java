package io.github.netcap.app;

import java.io.Closeable;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Service-owned bounded lifecycle for a parent-provided listener. Does not install routes or
 * attest listener/UID provenance. Parent must authenticate its route/listener arrangement before
 * calling start; a SO_ORIGINAL_DST match alone never establishes app identity.
 */
final class TransparentTlsListener implements Closeable {
    private final ServerSocket listener;
    private final TransparentTlsConnection engine;
    private final TransparentTlsAutoConnection automatic;
    private final Runnable routeFailure;
    private final ExecutorService handlers = Executors.newFixedThreadPool(4);
    private final ExecutorService relays = Executors.newFixedThreadPool(4);
    private final Semaphore permits = new Semaphore(4);
    private final java.util.Set<Socket> accepted = java.util.Collections.newSetFromMap(
        new java.util.concurrent.ConcurrentHashMap<Socket, Boolean>());
    private final AtomicLong ids;
    private volatile boolean closed;
    private Thread acceptor;

    TransparentTlsListener(ServerSocket trustedListener, String dnsName,
            java.net.InetSocketAddress fixedNumericTarget, LocalCertificateAuthority.Authority authority,
            LoopbackTlsProxy.Listener sink, AtomicLong sessionFlowIds) throws Exception {
        if (trustedListener == null || trustedListener.isClosed() || !trustedListener.isBound()
                || !trustedListener.getInetAddress().isLoopbackAddress() || sessionFlowIds == null)
            throw new IllegalArgumentException("bound loopback listener and session flow IDs required");
        listener = trustedListener;
        ids = sessionFlowIds;
        engine = new TransparentTlsConnection(dnsName, fixedNumericTarget, authority, sink, relays);
        automatic = null; routeFailure = null;
    }
    /** Caller must keep its route disabled unless the automatic safety gate is open. */
    TransparentTlsListener(ServerSocket trustedListener, LocalCertificateAuthority.Authority authority,
            LoopbackTlsProxy.Listener sink, AtomicLong sessionFlowIds,
            TransparentTlsAutoConnection.Observer observer, Runnable onRouteFailure) throws Exception {
        if (trustedListener == null || trustedListener.isClosed() || !trustedListener.isBound()
                || !trustedListener.getInetAddress().isLoopbackAddress() || sessionFlowIds == null || onRouteFailure == null)
            throw new IllegalArgumentException("bound loopback listener and session flow IDs required");
        listener = trustedListener; ids = sessionFlowIds; engine = null; routeFailure = onRouteFailure;
        automatic = new TransparentTlsAutoConnection(authority, sink, relays, observer);
    }
    synchronized void start() {
        if (closed || acceptor != null) throw new IllegalStateException("one-shot transparent lifecycle");
        acceptor = new Thread(this::accept, "tls-transparent-accept");
        acceptor.setDaemon(true); acceptor.start();
    }
    private void accept() {
        while (!closed) {
            try {
                final Socket socket = listener.accept();
                accepted.add(socket);
                if (closed || !permits.tryAcquire()) { socket.close(); accepted.remove(socket); continue; }
                try {
                    handlers.execute(() -> {
                        try {
                            long id=ids.incrementAndGet();
                            if (automatic == null) engine.handleAccepted(socket,id);
                            else {
                                TransparentTlsNative.OriginalDestination original;
                                try { original=TransparentTlsNative.capture(socket); }
                                catch (IOException noDestination) {
                                    // Cannot safely guess where to relay: stop the route for future flows.
                                    routeFailure.run(); return;
                                }
                                automatic.handle(socket,id,original);
                            }
                        }
                        catch (Exception ignored) { /* Never log traffic, keys or credentials. */ }
                        finally {
                            try { socket.close(); } catch (IOException ignored) {}
                            accepted.remove(socket);
                            permits.release();
                        }
                    });
                } catch (RuntimeException rejected) {
                    permits.release(); socket.close(); accepted.remove(socket);
                }
            } catch (IOException error) { close(); break; }
        }
    }
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        try { listener.close(); } catch (IOException ignored) {}
        for (Socket socket : accepted) {
            try { socket.close(); } catch (IOException ignored) {}
            accepted.remove(socket);
        }
        if (engine != null) engine.close();
        if (automatic != null) automatic.close();
        handlers.shutdownNow(); relays.shutdownNow();
    }
    /** Off UI thread/outside callbacks. Recorder may close only after true or incomplete marker. */
    boolean awaitClosed(long timeoutMillis) throws InterruptedException {
        if (timeoutMillis < 0 || timeoutMillis > 5000) throw new IllegalArgumentException("bounded drain required");
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        Thread thread = acceptor;
        if (thread != null && thread != Thread.currentThread()) {
            long remaining = deadline - System.nanoTime();
            if (remaining > 0) TimeUnit.NANOSECONDS.timedJoin(thread, remaining);
            if (thread.isAlive()) return false;
        }
        if (!handlers.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) return false;
        return relays.awaitTermination(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
    }
}
