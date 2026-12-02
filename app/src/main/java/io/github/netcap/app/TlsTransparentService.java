package io.github.netcap.app;

import android.app.*;
import android.content.*;
import android.content.pm.ServiceInfo;
import android.net.*;
import android.os.*;
import java.net.*;
import java.io.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONObject;

/** Explicit user-controlled single UID/IP transparent experiment; no automatic restart. */
public final class TlsTransparentService extends Service {
    static final String START="io.github.netcap.TLS_TRANSPARENT_START",START_AUTO="io.github.netcap.TLS_TRANSPARENT_AUTO_START",STOP="io.github.netcap.TLS_TRANSPARENT_STOP";
    private static final Object LOCK=new Object();
    private static String state="idle",message="",sessionId="";
    private static int listenPort,targetUid,targetPort;
    private static String targetHost="",targetAddress="";
    private static final AtomicLong uploaded=new AtomicLong(),downloaded=new AtomicLong();
    private final ExecutorService lifecycle=Executors.newSingleThreadExecutor();
    private final Handler main=new Handler(Looper.getMainLooper());
    private volatile boolean stopping,destroyed;
    private boolean admitted;
    private static long ownerSerial;
    private long owner;
    private volatile boolean cleanupUncertain;
    private TransparentTlsListener proxy;
    private volatile RootTlsController controller;
    private static String failureDetail="";
    private AndroidTlsSessionStore store;
    static JSONObject snapshot(){synchronized(LOCK){JSONObject o=new JSONObject();try{o.put("state",state).put("message",message).put("sessionId",sessionId).put("listenPort",listenPort).put("host",targetHost).put("address",targetAddress).put("uid",targetUid).put("targetPort",targetPort).put("uploaded",uploaded.get()).put("downloaded",downloaded.get()).put("failureDetail",failureDetail);}catch(Exception ignored){}return o;}}
    @Override public void onCreate(){super.onCreate();synchronized(LOCK){owner=++ownerSerial;state="idle";listenPort=0;}}
    private void publish(String s,String m){synchronized(LOCK){if(owner==ownerSerial){state=s;message=m;}}}
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        if(intent==null||STOP.equals(intent.getAction())){stopSession(startId);return START_NOT_STICKY;}
        if(!START.equals(intent.getAction())&&!START_AUTO.equals(intent.getAction())){stopSelfResult(startId);return START_NOT_STICKY;}
        synchronized(LOCK){if(destroyed||admitted||!state.equals("idle")&&!state.equals("error"))return START_NOT_STICKY;admitted=true;failureDetail="";state="starting";message="准备私有记录、监听与 Root 接管";sessionId="";listenPort=0;stopping=false;}
        try{foreground();}catch(Exception e){publish("error","需要允许可见通知后再启动");stopSelfResult(startId);return START_NOT_STICKY;}
        final Intent request=new Intent(intent);lifecycle.execute(()->begin(request,startId));return START_NOT_STICKY;
    }
    private void begin(Intent request,int startId){
        ServerSocket socket=null;
        final boolean automatic=START_AUTO.equals(request.getAction());
        try{
            if(stopping||destroyed)return;
            if(automatic&&!AutomaticTlsGate.enabled())throw new IOException("automatic TLS route not yet verified");
            int uid=request.getIntExtra("uid",-1),port=automatic?443:request.getIntExtra("port",443);
            String pkg=request.getStringExtra("package"),host=request.getStringExtra("host"),address=request.getStringExtra("address");
            if(uid<10000||uid>19999||uid==getApplicationInfo().uid||pkg==null||getPackageManager().getApplicationInfo(pkg,0).uid!=uid)
                throw new IOException("目标应用身份无效或已变化");
            if(!automatic&&(!LoopbackTlsProxy.validTargetHost(host)||host.matches("[0-9.]+")||!LoopbackTlsProxy.validTargetHost(address)||!address.matches("[0-9.]+")||port<1||port>65535))
                throw new IOException("需要有效域名、固定 IPv4 和端口");
            ConnectivityManager network=getSystemService(ConnectivityManager.class);
            for(Network n:network.getAllNetworks()){NetworkCapabilities c=network.getNetworkCapabilities(n);if(c==null||c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IOException("VPN 或网络状态不明确，拒绝接管");}
            InetSocketAddress target=automatic?null:new InetSocketAddress(InetAddress.getByName(address),port);
            if(!automatic&&!TransparentTlsConnection.eligible(target))throw new IOException("目标 IPv4 不在支持范围");
            if(automatic){host="";address="";}
            synchronized(LOCK){targetUid=uid;targetPort=port;targetHost=host;targetAddress=address;uploaded.set(0);downloaded.set(0);}
            LocalCertificateAuthority.Authority ca=new AndroidTlsCaStore(this).load();ca.certificate().checkValidity();
            store=new AndroidTlsSessionStore(this);final AndroidTlsSessionStore sink=store;
            synchronized(LOCK){sessionId=sink.id();}
            socket=new ServerSocket();socket.bind(new InetSocketAddress("127.0.0.1",0),4);
            LoopbackTlsProxy.Listener listener=new LoopbackTlsProxy.Listener(){
                public void flow(TlsFlowEvent event)throws IOException{try{sink.append(event);if(sink.truncated())throw new IOException("private event quota");}catch(IOException e){main.post(()->stopSession(startId));throw e;}}
                public void plaintext(boolean direction,byte[] data)throws IOException{plaintext(1,direction,data);}
                public void plaintext(long flow,boolean direction,byte[] data)throws IOException{try{if(!stopping&&!destroyed){sink.append(flow,direction,data);if(direction)uploaded.addAndGet(data.length);else downloaded.addAndGet(data.length);if(sink.truncated())throw new IOException("private body quota");}}catch(IOException e){main.post(()->stopSession(startId));throw e;}finally{java.util.Arrays.fill(data,(byte)0);}}
            };
            if(automatic)proxy=new TransparentTlsListener(socket,ca,listener,new AtomicLong(),(id,disposition)->{},()->main.post(()->{
                synchronized(LOCK){if(owner==ownerSerial)failureDetail="原目标不可验证，已停止自动接管";}
                stopSession(startId);
            }));
            else proxy=new TransparentTlsListener(socket,host,target,ca,listener,new AtomicLong());
            controller=new RootTlsController(this,socket);
            proxy.start();
            if(stopping||destroyed)return;
            if(automatic)controller.startAutomatic(uid);else controller.start(uid,port,address);
            if(stopping||destroyed)return;
            synchronized(LOCK){listenPort=socket.getLocalPort();}
            publish("running",automatic?"Root 会话已激活 · 自动 IPv4 TLS/H1 · 目标信任仍需实际验证":"Root 会话已激活 · 仅固定 IP 的 TLS/H1 · 目标信任仍需实际验证");
            main.postDelayed(health,1000);
        }catch(Exception failure){rememberControllerFailure();publish("error",automatic&&!AutomaticTlsGate.enabled()?"自动 TLS 尚未通过设备验证，未启动接管。":"启动失败：Root 授权、身份/规则/恢复检查或目标配置未通过。没有将信任标记为成功。");}
        finally{if(stopping||destroyed||!snapshot().optString("state").equals("running")){
            boolean clean=cleanup();if(socket!=null)try{socket.close();}catch(IOException ignored){}
            if(!clean)publish("error","启动未完成且规则清理未确认；停止目标连接并检查 Root 状态，必要时重启。");
            main.post(()->finish(startId));
        }}
    }
    private final Runnable health=new Runnable(){public void run(){if(destroyed||stopping)return;if(controller!=null&&!controller.isActive()){publish("error","Root 控制连接已失效，正在关闭代理并核对清理");stopSession(0);}else main.postDelayed(this,1000);}};
    private void stopSession(int startId){if(stopping)return;stopping=true;
        if("starting".equals(snapshot().optString("state"))){RootTlsController pending=controller;if(pending!=null)pending.cancelPendingStart();}
        publish("stopping","正在撤销本会话规则，再关闭连接并保存");main.removeCallbacks(health);lifecycle.execute(()->{boolean clean=cleanup();publish(clean?"idle":"error",clean?"会话已停止；系统 CA 信任没有被撤销":"规则清理未确认；停止目标连接并检查 Root 状态，必要时重启。不要清空系统防火墙。");main.post(()->finish(startId));});}
    private void rememberControllerFailure(){
        RootTlsController current=controller;if(current==null)return;
        String status=current.lastStatus(),reason=current.rejectionReason();
        // Show protocol codes only; raw su output can contain unrelated private data.
        if(!status.matches("[A-Z_]+(?: [a-z0-9_]+)?"))status="UNRECOGNIZED_STATUS";
        synchronized(LOCK){if(owner==ownerSerial)failureDetail="控制状态："+status+(reason.isEmpty()?"":" · "+reason);}
    }
    private boolean cleanup(){boolean clean=true;
        if(controller!=null){try{controller.close();}catch(Exception e){clean=false;rememberControllerFailure();}controller=null;}
        if(proxy!=null){proxy.close();try{if(!proxy.awaitClosed(2000))clean=false;}catch(InterruptedException e){Thread.currentThread().interrupt();clean=false;}proxy=null;}
        if(store!=null){if(!clean)store.markIncomplete();try{store.close();}catch(Exception e){clean=false;}store=null;}
        if(!clean)cleanupUncertain=true;
        synchronized(LOCK){if(owner==ownerSerial)listenPort=0;}return clean&&!cleanupUncertain;
    }
    private void finish(int startId){synchronized(LOCK){if(owner!=ownerSerial||destroyed)return;}
        // Admission remains closed until this service instance is actually destroyed.
        if(startId>0){if(stopSelfResult(startId))stopForeground(STOP_FOREGROUND_REMOVE);else{stopSelf();stopForeground(STOP_FOREGROUND_REMOVE);}}
        else{stopSelf();stopForeground(STOP_FOREGROUND_REMOVE);}
    }
    private void foreground(){NotificationManager manager=getSystemService(NotificationManager.class);manager.createNotificationChannel(new NotificationChannel("tls-transparent","TLS Root 实验",NotificationManager.IMPORTANCE_LOW));if(checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED||!manager.areNotificationsEnabled()||manager.getNotificationChannel("tls-transparent").getImportance()==NotificationManager.IMPORTANCE_NONE)throw new SecurityException();
        PendingIntent stop=PendingIntent.getService(this,84,new Intent(this,TlsTransparentService.class).setAction(STOP),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        PendingIntent open=PendingIntent.getActivity(this,85,new Intent(this,TlsTransparentActivity.class),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification notification=new Notification.Builder(this,"tls-transparent").setSmallIcon(R.drawable.ic_launcher).setContentTitle("NetCap · Root TLS 实验").setContentText("正在准备或接管单目标连接").setContentIntent(open).setOngoing(true).setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE).addAction(new Notification.Action.Builder(null,"停止并撤销规则",stop).build()).build();startForeground(84,notification,ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
    }
    @Override public void onDestroy(){destroyed=true;stopping=true;RootTlsController pending=controller;if(pending!=null)pending.cancelPendingStart();main.removeCallbacksAndMessages(null);lifecycle.execute(this::cleanup);lifecycle.shutdown();synchronized(LOCK){if(owner==ownerSerial&&(state.equals("running")||state.equals("starting")||state.equals("stopping")))state="idle";}super.onDestroy();}
    @Override public IBinder onBind(Intent i){return null;}
}
