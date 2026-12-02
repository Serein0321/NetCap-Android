package io.github.netcap.app;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Credentials;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.Os;
import java.io.*;
import java.net.ServerSocket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.*;

/** App owns and accepts the listener; root only pins its FD and controls one UID/port.
 * Call start/close from a service worker. ACTIVE means rules installed, not TLS readiness.
 */
public final class RootTlsController implements AutoCloseable {
    static { System.loadLibrary("netcap_tls_socket_bridge"); }
    private static native int duplicateListenerPort(int port) throws IOException;
    static int duplicateListener(ServerSocket listener) throws IOException {
        if (listener == null || listener.isClosed() || !listener.isBound()
                || !"127.0.0.1".equals(listener.getInetAddress().getHostAddress())) return -1;
        int port = listener.getLocalPort();
        int duplicate = duplicateListenerPort(port);
        if (duplicate >= 0 && (listener.isClosed() || listener.getLocalPort() != port)) {
            ParcelFileDescriptor.adoptFd(duplicate).close(); return -1;
        }
        return duplicate;
    }
    private final Context context;
    private final ServerSocket listener;
    private final ScheduledExecutorService timers = Executors.newSingleThreadScheduledExecutor();
    private final Object writeLock = new Object();
    private final BlockingQueue<String> statuses = new ArrayBlockingQueue<>(64);
    private volatile LocalSocket channel;
    private LocalServerSocket server;
    private java.lang.Process root;
    private ScheduledFuture<?> heartbeat;
    private File secret;
    private volatile boolean active, closed, cancelRequested;
    private volatile String lastStatus = "NEW";
    private volatile String rejectionReason = "";
    String rejectionReason() { return rejectionReason; }
    /** Cancel a pending handshake without waiting for start's synchronized worker. */
    void cancelPendingStart() {
        cancelRequested=true;active=false;
        LocalServerSocket listening=server;
        if(listening!=null)try{listening.close();}catch(IOException ignored){}
        LocalSocket connected=channel;
        if(connected!=null)try{connected.close();}catch(IOException ignored){}
    }
    private void readRootOutput(InputStream in) throws IOException {
        StringBuilder line=new StringBuilder();boolean overflow=false;int c;
        while((c=in.read())!=-1) {
            if(c=='\n') {
                if(!overflow) {
                    try {
                        org.json.JSONObject result=new org.json.JSONObject(line.toString());
                        if("route-result".equals(result.optString("event")) && "controller".equals(result.optString("operation"))) {
                            String reason=result.optString("reason");
                            if(reason.matches("[a-z0-9_]{1,120}"))rejectionReason=reason;
                        }
                    }catch(Exception ignored){} // su output is untrusted; never show or persist it.
                }
                line.setLength(0);overflow=false;
            } else if(line.length()<512&&!overflow)line.append((char)c);
            else {line.setLength(0);overflow=true;}
        }
    }

    public RootTlsController(Context context, ServerSocket listener) throws IOException {
        this.context = context.getApplicationContext();
        this.listener = listener;
        if (listener == null || !listener.isBound() || listener.isClosed()
                || !"127.0.0.1".equals(listener.getInetAddress().getHostAddress())
                || listener.getLocalPort() < 1024)
            throw new IOException("Root route requires the running app-owned IPv4 loopback listener");
    }
    public boolean isActive() { return active; }
    public String lastStatus() { return lastStatus; }
    private static String randomHex() {
        byte[] bytes = new byte[16]; new SecureRandom().nextBytes(bytes);
        StringBuilder out = new StringBuilder(32);
        for (byte b : bytes) out.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
        return out.toString();
    }
    private void rejectVpn() throws IOException {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        if (cm == null) throw new IOException("Cannot inspect VPN state");
        for (Network network : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(network);
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                throw new IOException("VPN or unknown network state blocks root routing");
        }
    }
    public void start(int targetUid, int targetPort) throws Exception {
        throw new IOException("A fixed public IPv4 destination is required");
    }
    public void start(int targetUid, int targetPort, String fixedIPv4) throws Exception {
        if (fixedIPv4 == null || !fixedIPv4.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))
            throw new IOException("Numeric IPv4 destination required");
        byte[] destination = java.net.InetAddress.getByName(fixedIPv4).getAddress();
        if (destination.length != 4 || !java.net.InetAddress.getByAddress(destination).getHostAddress().equals(fixedIPv4))
            throw new IOException("Canonical IPv4 required");
        startFrame(targetUid, targetPort, destination, 1);
    }
    /** V2 route is intentionally rejected until the independent Java/native gates are opened. */
    void startAutomatic(int targetUid) throws Exception {
        if (!AutomaticTlsGate.enabled()) throw new IOException("automatic TLS route not yet verified");
        startFrame(targetUid, 443, new byte[4], 2);
    }
    private synchronized void startFrame(int targetUid, int targetPort, byte[] destination, int version) throws Exception {
        if (closed || cancelRequested || root != null) throw new IOException("Controller is single use or cancelled");
        if (targetUid < 10000 || targetUid > 19999 || targetUid == Process.myUid()
                || targetPort < 1 || targetPort > 65535 || targetPort == listener.getLocalPort())
            throw new IOException("Invalid explicit UID/port scope");
        rejectVpn();
        String name = randomHex(), nonce = randomHex();
        File directory = new File(context.getFilesDir(), "route-controller");
        if (!directory.isDirectory() && !directory.mkdir()) throw new IOException("Cannot create private route directory");
        Os.chmod(directory.getAbsolutePath(), 0700);
        if (!directory.getCanonicalPath().equals(new File(context.getFilesDir().getCanonicalFile(), "route-controller").getPath()))
            throw new IOException("Noncanonical controller directory");
        secret = new File(directory, name);
        if (!secret.createNewFile()) throw new IOException("Private nonce collision");
        Os.chmod(secret.getAbsolutePath(), 0600);
        try (FileOutputStream out = new FileOutputStream(secret)) {
            out.write(nonce.getBytes(StandardCharsets.US_ASCII)); out.getFD().sync();
        }
        server = new LocalServerSocket("netcap.route." + name); // Android constructor is ABSTRACT, never RESERVED.
        ScheduledFuture<?> deadline = timers.schedule(() -> {
            try { server.close(); } catch (IOException ignored) { }
            LocalSocket socket = channel;
            if (socket != null) try { socket.close(); } catch (IOException ignored) { }
            if (root != null) root.destroy();
        }, 45, TimeUnit.SECONDS);
        try (CaptureService.RootWindowLease ignored = CaptureService.RootWindowLease.pause()) {
            if(cancelRequested)throw new IOException("Root startup cancelled");
            root = CaptureService.root(context, "route-controller " + name + " " + Process.myUid() + " " + Process.myPid());
            // Always drain su output; protocol itself uses only the authenticated local socket.
            Thread drain = new Thread(() -> {
                try (InputStream in = root.getInputStream()) {
                    readRootOutput(in);
                } catch (IOException ignoredError) { }
                statuses.offer("ROOT_EXIT");
                try { server.close(); } catch (IOException ignoredError) { }
            }, "root-route-output");
            drain.setDaemon(true); drain.start();
            channel = server.accept();
            if(cancelRequested)throw new IOException("Root startup cancelled");
            channel.setSoTimeout(10000);
            Credentials peer = channel.getPeerCredentials();
            if (peer.getUid() != 0 || peer.getPid() <= 0) throw new IOException("Root channel peer rejected");
            byte[] frame = ByteBuffer.allocate(52).order(ByteOrder.BIG_ENDIAN)
                .put(new byte[]{'N','C','R','C'}).putInt(version)
                .put(nonce.getBytes(StandardCharsets.US_ASCII)).putInt(targetUid).putInt(targetPort).put(destination).array();
            int duplicate = duplicateListener(listener);
            if (duplicate < 0) throw new IOException("Android listener FD duplication unavailable");
            try (ParcelFileDescriptor fd = ParcelFileDescriptor.adoptFd(duplicate)) {
                channel.setFileDescriptorsForSend(new FileDescriptor[]{fd.getFileDescriptor()});
                channel.getOutputStream().write(frame);
                channel.getOutputStream().flush();
                channel.setFileDescriptorsForSend(null);
            }
            channel.setSoTimeout(0);
            Thread reader = new Thread(() -> {
                try {
                    InputStream in = channel.getInputStream();
                    for (;;) {
                        StringBuilder line = new StringBuilder();
                        int c;
                        while ((c = in.read()) != -1 && c != '\n') {
                            if (line.length() >= 160) throw new IOException("Oversized root status");
                            line.append((char)c);
                        }
                        if (c == -1) break;
                        synchronized (writeLock) {
                            lastStatus = line.toString(); statuses.offer(lastStatus);
                            if (!lastStatus.equals("ACTIVE")) active = false;
                        }
                    }
                } catch (IOException e) { statuses.offer("CHANNEL_ERROR"); }
                finally {
                    synchronized (writeLock) {
                        active = false;
                        if ("ACTIVE".equals(lastStatus)) lastStatus = "EOF";
                        statuses.offer("EOF");
                    }
                }
            }, "root-route-status");
            reader.setDaemon(true); reader.start();
            String result = statuses.poll(20, TimeUnit.SECONDS);
            if (!"ACTIVE".equals(result)) throw new IOException("Root controller rejected: " + result);
            rejectVpn();
            synchronized (writeLock) {
                if (cancelRequested || !"ACTIVE".equals(lastStatus)) throw new IOException("Controller stopped during handshake: " + lastStatus);
                active = true;
            }
            heartbeat = timers.scheduleAtFixedRate(() -> {
                try { rejectVpn(); send("PING"); }
                catch (IOException e) { active = false; try { channel.close(); } catch (IOException ignoredError) { } }
            }, 0, 1, TimeUnit.SECONDS);
        } catch (Exception e) {
            try { close(); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
            throw e;
        } finally {
            deadline.cancel(false);
            try { server.close(); } catch (IOException ignored) { }
            // Native has already read and verified the exact private file before connecting.
            if (secret != null && secret.exists() && !secret.delete()) secret.deleteOnExit();
        }
    }
    private void send(String message) throws IOException {
        synchronized (writeLock) {
            if (channel == null) throw new IOException("Root channel absent");
            channel.getOutputStream().write(message.getBytes(StandardCharsets.US_ASCII));
            channel.getOutputStream().flush();
        }
    }
    @Override public synchronized void close() throws IOException {
        if (closed) {
            if (!"CLEAN".equals(lastStatus) && root != null) throw new IOException("Cleanup not proven: " + lastStatus);
            return;
        }
        closed = true; active = false;
        if (heartbeat != null) heartbeat.cancel(false);
        boolean clean = root == null;
        try {
            if (channel != null) {
                try { send("STOP"); } catch (IOException ignored) { }
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
                while (System.nanoTime() < deadline) {
                    String status;
                    try { status = statuses.poll(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
                    if ("CLEAN".equals(status)) { clean = true; lastStatus = status; break; }
                    if (status == null || status.startsWith("QUARANTINE") || status.startsWith("REJECTED") || status.equals("EOF")) break;
                }
            }
        } finally {
            timers.shutdownNow();
            if (channel != null) try { channel.close(); } catch (IOException ignored) { }
            if (server != null) try { server.close(); } catch (IOException ignored) { }
            if (root != null) root.destroy(); // independent watchdog retains actual app socket/lock until cleanup.
            if (secret != null && secret.exists()) secret.delete();
        }
        if (!clean) throw new IOException("Root route cleanup unconfirmed: " + lastStatus);
    }
}
