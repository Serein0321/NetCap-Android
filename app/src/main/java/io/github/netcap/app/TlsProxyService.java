package io.github.netcap.app;

import android.app.*;
import android.content.*;
import android.content.pm.ServiceInfo;
import android.os.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONObject;

/** User-started loopback CONNECT analysis. Never edits system proxy, Root routes or trust. */
public final class TlsProxyService extends Service {
    static final String START = "io.github.netcap.TLS_PROXY_START", STOP = "io.github.netcap.TLS_PROXY_STOP";
    private static final Object LOCK = new Object();
    private static String state = "idle", host = "", message = "", sessionId = "";
    private static int targetPort, listenPort;
    private static final AtomicLong uploaded = new AtomicLong(), downloaded = new AtomicLong();
    private static volatile boolean recordTruncated;
    private final ExecutorService lifecycle = Executors.newSingleThreadExecutor();
    private LoopbackTlsProxy proxy;
    private AndroidTlsSessionStore store;
    private boolean destroyed, stopping;
    private long generation;

    static JSONObject snapshot() {
        synchronized (LOCK) {
            JSONObject out = new JSONObject();
            try { out.put("state",state).put("host",host).put("targetPort",targetPort).put("listenPort",listenPort)
                .put("sessionId",sessionId).put("uploaded",uploaded.get()).put("downloaded",downloaded.get())
                .put("recordTruncated",recordTruncated).put("message",message); } catch (Exception ignored) {}
            return out;
        }
    }
    static List<String> sessions(Context context) { return AndroidTlsSessionStore.sessions(context); }
    static String preview(Context context, String id) throws Exception { return AndroidTlsSessionStore.preview(context,id); }
    static boolean deleteSession(Context context, String id) throws IOException {
        synchronized (LOCK) {
            if (Objects.equals(sessionId,id) && (state.equals("running") || state.equals("starting") || state.equals("stopping")))
                throw new IOException("session still active");
            return AndroidTlsSessionStore.deleteSession(context,id);
        }
    }
    private boolean cancelled(long token) { synchronized (LOCK) { return destroyed || stopping || generation != token; } }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || STOP.equals(intent.getAction())) { shutdown(startId); return START_NOT_STICKY; }
        if (!START.equals(intent.getAction())) { stopSelfResult(startId); return START_NOT_STICKY; }
        final long token; final String requestedHost; final int requestedPort;
        synchronized (LOCK) {
            if (destroyed || state.equals("running") || state.equals("starting") || state.equals("stopping")) return START_NOT_STICKY;
            token = ++generation; stopping = false; state = "starting";
            requestedHost = host = intent.getStringExtra("host"); requestedPort = targetPort = intent.getIntExtra("port",443);
            message = "正在启动本机显式代理；未修改系统代理或路由"; listenPort = 0; sessionId = "";
            uploaded.set(0); downloaded.set(0); recordTruncated = false;
        }
        try { foreground(); }
        catch (Exception error) { failed(token, startId); return START_NOT_STICKY; }
        lifecycle.execute(() -> start(token, startId, requestedHost, requestedPort));
        return START_NOT_STICKY;
    }
    private void start(long token, int startId, String requestedHost, int requestedPort) {
        LoopbackTlsProxy candidate = null; AndroidTlsSessionStore recorder = null; boolean published = false;
        try {
            if (cancelled(token)) return;
            LocalCertificateAuthority.Authority ca = new AndroidTlsCaStore(this).load();
            if (cancelled(token)) return;
            ca.certificate().checkValidity();
            recorder = new AndroidTlsSessionStore(this);
            if (cancelled(token)) return;
            final AndroidTlsSessionStore sink = recorder;
            candidate = new LoopbackTlsProxy(requestedHost, requestedPort, ca, new LoopbackTlsProxy.Listener() {
                public void flow(TlsFlowEvent event) {
                    try {
                        // Terminal own-socket evidence belongs to this local sink even after STOP fences
                        // new traffic. Shutdown drains workers before writing this sink's footer.
                        if (cancelled(token) && event.stage!=TlsFlowEvent.Stage.CLOSED && event.stage!=TlsFlowEvent.Stage.FAILED) return;
                        sink.append(event); recordTruncated |= sink.truncated();
                    } catch (IOException error) {
                        recordTruncated = true;
                        synchronized (LOCK) { if (generation == token) message = "连接证据保存失败；正在停止代理，PCAP关联证据不完整"; }
                        new Handler(getMainLooper()).post(() -> { if (!cancelled(token)) shutdown(startId); });
                    }
                }
                public void plaintext(boolean outbound, byte[] bytes) throws IOException { plaintext(1, outbound, bytes); }
                public void plaintext(long flowId, boolean outbound, byte[] bytes) {
                    try {
                        if (cancelled(token)) return;
                        if (outbound) uploaded.addAndGet(bytes.length); else downloaded.addAndGet(bytes.length);
                        sink.append(flowId,outbound,bytes); recordTruncated |= sink.truncated();
                    } catch (IOException error) {
                        recordTruncated = true;
                        synchronized (LOCK) { if (generation == token) message = "私有记录失败；正在停止代理，已有记录可能不完整"; }
                        new Handler(getMainLooper()).post(() -> { if (!cancelled(token)) shutdown(startId); });
                    } finally { Arrays.fill(bytes,(byte)0); }
                }
            });
            // Atomic cancellation/start/publication fence: STOP cannot race past this check.
            synchronized (LOCK) {
                if (cancelled(token)) return;
                int port = candidate.start();
                proxy = candidate; store = recorder; published = true;
                listenPort = port; sessionId = recorder.id(); state = "running";
                message = "仅本机显式 CONNECT · 固定一个目标 · 未接管游戏流量";
            }
        } catch (Exception error) { failed(token, startId); }
        finally { if (!published) closeResources(candidate, recorder); }
    }
    private void foreground() {
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel("tls-analysis","TLS 显式代理",NotificationManager.IMPORTANCE_LOW));
        if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED
                || !manager.areNotificationsEnabled()
                || manager.getNotificationChannel("tls-analysis").getImportance()==NotificationManager.IMPORTANCE_NONE)
            throw new SecurityException("visible stop notification required");
        PendingIntent open = PendingIntent.getActivity(this,73,new Intent(this,TlsProxyActivity.class),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this,74,new Intent(this,TlsProxyService.class).setAction(STOP),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification note = new Notification.Builder(this,"tls-analysis").setSmallIcon(R.drawable.ic_launcher)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentTitle("NetCap · TLS 显式代理").setContentText("仅本机固定目标 · 敏感明文私有记录")
            .setContentIntent(open).setOngoing(true).addAction(new Notification.Action.Builder(null,"停止代理",stop).build()).build();
        startForeground(73,note,ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
    }
    private void failed(long token, int startId) {
        synchronized (LOCK) {
            if (generation != token || destroyed || stopping) return;
            state="error"; message="启动失败：请核对本机 CA、目标域名/端口和私有存储；未改变网络设置"; listenPort=0;
        }
        finishOnMain(token, startId);
    }
    private void finishOnMain(long token, int startId) {
        new Handler(getMainLooper()).post(() -> {
            synchronized (LOCK) {
                if (destroyed || generation != token) return;
                // A newer START delivery must not be stopped by this older completion.
                if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE);
            }
        });
    }
    private void shutdown(int startId) {
        final long token; final LoopbackTlsProxy oldProxy; final AndroidTlsSessionStore oldStore;
        synchronized (LOCK) {
            if (destroyed) return;
            token=++generation; stopping=true; state="stopping";
            message="正在关闭连接并保存私有记录"; listenPort=0;
            oldProxy=proxy; proxy=null; oldStore=store; store=null;
        }
        if(oldProxy!=null)oldProxy.close();
        lifecycle.execute(() -> {
            closeResources(oldProxy, oldStore);
            synchronized (LOCK) {
                if (generation != token || destroyed) return;
                stopping=false; state="idle"; message="已停止；未安装或撤销任何系统 CA";
            }
            finishOnMain(token, startId);
        });
    }
    private static void closeResources(LoopbackTlsProxy p, AndroidTlsSessionStore s) {
        boolean drained=true;
        if(p!=null){
            p.close();
            try {drained=p.awaitClosed(2000);}
            catch(InterruptedException interrupted){Thread.currentThread().interrupt();drained=false;}
        }
        if(!drained){recordTruncated=true;if(s!=null)s.markIncomplete();}
        if(s!=null)try{s.close();}catch(Exception error){recordTruncated=true;}
    }
    @Override public void onDestroy() {
        final LoopbackTlsProxy oldProxy; final AndroidTlsSessionStore oldStore;
        synchronized (LOCK) {
            destroyed=true; stopping=true; generation++;
            oldProxy=proxy;proxy=null;oldStore=store;store=null;
            if(!state.equals("error"))state="idle";listenPort=0;
        }
        if(oldProxy!=null)oldProxy.close();
        lifecycle.execute(()->closeResources(oldProxy,oldStore));
        // Do not drop queued cleanup tasks; cancelled in-flight startup cleans its locals in finally.
        lifecycle.shutdown();
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent){return null;}
}
