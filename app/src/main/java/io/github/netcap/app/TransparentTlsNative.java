package io.github.netcap.app;

import android.os.ParcelFileDescriptor;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Narrow IPv4 SO_ORIGINAL_DST query. Does not authenticate a listener, UID or NAT rule. */
final class TransparentTlsNative {
    private TransparentTlsNative() {}
    private static final class Library {
        static { System.loadLibrary("netcap_tls_socket_bridge"); }
        static void ensureLoaded() {}
    }
    /** Bound to the exact Java Socket queried; cannot be supplied from intent extras or flags. */
    static final class OriginalDestination {
        private final Socket socket;
        private final InetSocketAddress endpoint;
        private OriginalDestination(Socket socket, InetSocketAddress endpoint) {
            this.socket = socket; this.endpoint = endpoint;
        }
        InetSocketAddress forSocket(Socket accepted) throws IOException {
            if (accepted != socket || accepted.isClosed()) throw new IOException("original destination socket mismatch");
            return endpoint;
        }
    }
    static OriginalDestination capture(Socket accepted) throws IOException {
        if (accepted == null || !accepted.isConnected() || accepted.isClosed()
                || accepted.getChannel() != null && !accepted.getChannel().isBlocking())
            throw new IOException("connected blocking accepted socket required");
        try {
            Library.ensureLoaded();
            // fromSocket duplicates the descriptor. JNI borrows it synchronously; close only this dup.
            try (ParcelFileDescriptor descriptor = ParcelFileDescriptor.fromSocket(accepted)) {
                byte[] value = originalDestination(descriptor.getFd());
                if (value == null || value.length != 6) throw new IOException("invalid native original destination");
                byte[] address = java.util.Arrays.copyOf(value, 4);
                int port = (value[4] & 255) * 256 + (value[5] & 255);
                return new OriginalDestination(accepted,
                    new InetSocketAddress(InetAddress.getByAddress(address), port));
            }
        } catch (LinkageError unavailable) {
            throw new IOException("original destination bridge unavailable", unavailable);
        }
    }
    /** Inspect without consuming the stream, so an unsupported connection can be relayed intact.
     * This only classifies ClientHello; it neither enables routing nor authenticates the server. */
    static TlsClientHelloInspector.Result inspectClientHello(Socket accepted) throws IOException {
        if (accepted == null || !accepted.isConnected() || accepted.isClosed())
            throw new IOException("connected accepted socket required");
        try {
            Library.ensureLoaded();
            try (ParcelFileDescriptor descriptor = ParcelFileDescriptor.fromSocket(accepted)) {
                long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(3);
                for (;;) {
                    byte[] bytes = peekClientHello(descriptor.getFd());
                    if (bytes == null) throw new IOException("invalid peek result");
                    TlsClientHelloInspector.Result result = TlsClientHelloInspector.inspect(bytes);
                    java.util.Arrays.fill(bytes, (byte) 0);
                    if (result.decision != TlsClientHelloInspector.Decision.NEED_MORE) return result;
                    if (System.nanoTime() >= deadline) return TlsClientHelloInspector.bypass();
                    try { Thread.sleep(20); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("peek interrupted", e); }
                }
            }
        } catch (LinkageError unavailable) { throw new IOException("peek bridge unavailable", unavailable); }
    }
    private static native byte[] originalDestination(int borrowedFd) throws IOException;
    private static native byte[] peekClientHello(int borrowedFd) throws IOException;
}
