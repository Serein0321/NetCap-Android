package io.github.netcap.app;

import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.os.*;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.widget.*;
import java.util.Locale;
import org.json.JSONObject;

/** Explicit single-UID / single-endpoint Root experiment. Service owns all blocking work. */
public final class TlsTransparentActivity extends Activity {
    private HomeStyle style;
    private ThemePalette palette;
    private EditText host,address,port;
    private CheckBox consent;
    private Button start,stop;
    private TextView target,status;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private boolean visible;
    private String localNotice="";
    private long submittedUntil;
    private final Runnable tick=new Runnable(){public void run(){if(visible){refresh();handler.postDelayed(this,500);}}};

    @Override public void onCreate(Bundle state) {
        setTheme(ThemeUi.app(this));super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        palette=ThemeUi.palette(this);style=new HomeStyle(this,palette);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(palette.bg);
        scroll.setOnApplyWindowInsetsListener((v,in)->{
            android.graphics.Insets safe=in.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
            v.setPadding(safe.left+style.dp(16),safe.top+style.dp(12),safe.right+style.dp(16),
                Math.max(safe.bottom,in.getInsets(WindowInsets.Type.ime()).bottom)+style.dp(24));return in;
        });
        FrameLayout frame=new FrameLayout(this);scroll.addView(frame);
        LinearLayout body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);
        frame.addView(body,new FrameLayout.LayoutParams(-1,-2,Gravity.TOP|Gravity.CENTER_HORIZONTAL));
        frame.addOnLayoutChangeListener((v,a,b,c,d,e,f,g,h)->{
            int width=Math.min(frame.getWidth(),style.dp(640));
            if(body.getLayoutParams().width!=width){body.getLayoutParams().width=width;body.requestLayout();}
        });
        add(body,style.action("返回 · 已启动实验需使用停止按钮结束",palette.accent,this::finish));
        add(body,style.title("单应用 TLS 透明实验",24,palette.text));
        add(body,style.text("真实 Root 实验 · 待设备验收",14,palette.warning));
        add(body,style.text("仅处理工作台所选单个应用 UID、一个 DNS 域名及其固定 IPv4 与端口。请先确认该域名实际连接此 IP；本页不会查询 DNS 或自动追踪地址变化。需要获授权且已信任本机 CA 的测试客户端，限定 TLS 1.2/1.3 与 HTTP/1.1。",13,palette.muted));
        add(body,style.text("服务会尝试真实 Root 控制；Root 拒绝、规则安装失败、证书信任失败及不支持的设备必须以实际结果判断。监听、规则提交或非零字节均不等于目标已信任或完成设备验收。不支持证书固定绕过、QUIC、HTTP/2 或 mTLS 代持。明文记录可能含账号、Cookie 和令牌。",13,palette.warning));
        target=style.text("读取工作台目标…",13,palette.text);target.setId(1608);add(body,target);
        add(body,style.text("DNS 域名（不含协议、路径或端口）",13,palette.text));
        host=editor(1601,"api.example.test",false);add(body,host);
        add(body,style.text("固定数字 IPv4（禁止 loopback）",13,palette.text));
        address=editor(1602,"例如 192.0.2.10",false);add(body,address);
        add(body,style.text("目标端口",13,palette.text));
        port=editor(1603,"443",true);port.setText("443");add(body,port);
        consent=new CheckBox(this);consent.setId(1604);consent.setTextColor(palette.text);
        consent.setButtonTintList(android.content.res.ColorStateList.valueOf(palette.accent));
        consent.setText("我有权分析此应用与目标，已准备受信任的测试客户端，同意本次 Root 路由实验及应用私有明文记录风险。");add(body,consent);
        start=style.button("启动单应用透明实验",true);start.setId(1605);start.setOnClickListener(v->startExperiment());add(body,start);
        stop=style.button("停止实验并清理本次规则",false);stop.setId(1606);stop.setOnClickListener(v->stopExperiment());add(body,stop);
        status=style.text("尚未提交启动请求。",13,palette.text);status.setId(1607);status.setTextIsSelectable(true);add(body,status);
        add(body,style.text("离开本页不会自动停止服务。请用停止按钮或通知结束本次实验，并检查服务返回的清理结果；停止不会删除 CA 或撤销已安装的信任。需要按设备及目标进程分别完成 TLS 正向和不受信 CA 负向验证。",12,palette.muted));
        if(state!=null){host.setText(state.getString("host",""));address.setText(state.getString("address",""));port.setText(state.getString("port","443"));consent.setChecked(state.getBoolean("consent"));localNotice=state.getString("notice","");}
        setContentView(scroll);scroll.requestApplyInsets();
        scroll.getViewTreeObserver().addOnGlobalLayoutListener(()->{
            View focused=getCurrentFocus();if(focused instanceof EditText)revealInput(scroll,focused);
        });
        if(state!=null){final int focus=state.getInt("focus",-1),y=state.getInt("scroll",0);scroll.post(()->{
            scroll.scrollTo(0,y);View field=findViewById(focus);if(field!=null){
                field.requestFocus();
                // Wait for the restored focus and new-width layout before revealing its rectangle.
                field.post(()->revealInput(scroll,field));
            }
        });}
    }
    private void revealInput(ScrollView scroll,View field){
        if(field.getHeight()==0||scroll.getHeight()==0)return;
        android.graphics.Rect bounds=new android.graphics.Rect(0,0,field.getWidth(),field.getHeight());
        scroll.offsetDescendantRectToMyCoords(field,bounds);
        int top=scroll.getScrollY()+scroll.getPaddingTop();
        int bottom=scroll.getScrollY()+scroll.getHeight()-scroll.getPaddingBottom();
        // ScrollView's default requestRectangle path does not account for our inset padding.
        if(bounds.bottom>bottom)scroll.scrollBy(0,bounds.bottom-bottom);
        else if(bounds.top<top)scroll.scrollBy(0,bounds.top-top);
    }
    private void add(LinearLayout body,View child){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.topMargin=style.dp(12);body.addView(child,p);}
    private EditText editor(int id,String hint,boolean number){
        EditText field=new EditText(this);field.setId(id);field.setSingleLine(true);field.setHint(hint);field.setTextColor(palette.text);field.setHintTextColor(palette.muted);
        field.setInputType(number?android.text.InputType.TYPE_CLASS_NUMBER:android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_URI);
        field.setImeOptions(EditorInfo.IME_ACTION_NEXT);return field;
    }
    private SharedPreferences settings(){return getSharedPreferences("settings",0);}
    private boolean validDns(String value){
        if(value.length()>253||value.isEmpty()||value.matches("[0-9.]+")||value.indexOf('.')<1)return false;
        for(String label:value.split("\\.",-1))if(label.length()>63||!label.matches("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"))return false;
        return true;
    }
    private boolean validIpv4(String value){
        String[] parts=value.split("\\.",-1);if(parts.length!=4)return false;
        int first=-1;
        for(int i=0;i<4;i++){
            if(!parts[i].matches("0|[1-9][0-9]{0,2}"))return false;
            int n=Integer.parseInt(parts[i]);if(n>255)return false;if(i==0)first=n;
        }
        return first!=0&&first!=127&&first<224;
    }
    private String scopeError(int uid,String pkg){
        if(uid<10000||uid>19999)return "请先在工作台选择 UID 10000–19999 的单个应用。";
        if(uid==android.os.Process.myUid()||getPackageName().equals(pkg))return "不能将 NetCap 自身设为透明实验目标。";
        if(pkg.isEmpty())return "工作台目标缺少应用包名，请重新选择。";
        try {if(getPackageManager().getApplicationInfo(pkg,0).uid!=uid)return "工作台 UID 与已安装应用身份不一致，请重新选择。";}
        catch(PackageManager.NameNotFoundException e){return "无法确认工作台应用身份，请重新选择可见的已安装应用。";}
        return "";
    }
    private boolean notificationsReady(){
        if(checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED){
            new AlertDialog.Builder(this).setTitle("需要可见的停止通知").setMessage("Root 实验可能在离开页面后继续运行。请允许通知以便随时停止；授权后需再次点击启动，不会自动启动。")
                .setNegativeButton("取消",null).setPositiveButton("请求通知权限",(d,w)->requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},7610)).show();return false;
        }
        NotificationManager manager=getSystemService(NotificationManager.class);
        NotificationChannel channel=manager.getNotificationChannel("tls-transparent");
        if(!manager.areNotificationsEnabled()||(channel!=null&&channel.getImportance()==NotificationManager.IMPORTANCE_NONE)){
            new AlertDialog.Builder(this).setTitle("通知被关闭，实验未启动").setMessage("请在系统设置中打开 NetCap 透明实验通知，然后返回再次启动。")
                .setNegativeButton("取消",null).setPositiveButton("通知设置",(d,w)->{
                    try {startActivity(new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(android.provider.Settings.EXTRA_APP_PACKAGE,getPackageName()));}
                    catch(Exception e){localNotice="无法打开通知设置，请手动在系统设置允许通知。";refresh();}
                }).show();return false;
        }
        return true;
    }
    private void startExperiment(){
        String name=host.getText().toString().trim().toLowerCase(Locale.ROOT),ip=address.getText().toString().trim();
        if(!validDns(name)){host.setError("请输入完整 DNS 域名，不含协议、端口、路径或通配符");return;}
        if(!validIpv4(ip)){address.setError("请输入规范数字 IPv4，禁止 0/8、loopback 与组播地址");return;}
        int number;try {number=Integer.parseInt(port.getText().toString().trim());}catch(NumberFormatException e){port.setError("请输入 1–65535 的端口");return;}
        if(number<1||number>65535){port.setError("请输入 1–65535 的端口");return;}
        SharedPreferences prefs=settings();int uid=prefs.getInt("uid",-1);String pkg=prefs.getString("package","");
        String error=scopeError(uid,pkg);if(!error.isEmpty()){localNotice=error;refresh();return;}
        if(!consent.isChecked()){localNotice="请先确认目标授权、客户端信任准备及明文记录风险。";refresh();return;}
        if(!notificationsReady())return;
        try {
            startForegroundService(new Intent(this,TlsTransparentService.class).setAction("io.github.netcap.TLS_TRANSPARENT_START")
                .putExtra("host",name).putExtra("address",ip).putExtra("port",number).putExtra("uid",uid).putExtra("package",pkg));
            submittedUntil=SystemClock.elapsedRealtime()+1500;localNotice="已提交启动请求；等待真实 Root 与服务结果，不代表目标已信任。";refresh();
        } catch(Exception e){localNotice="无法提交透明实验：请检查通知权限、前台服务限制与设备状态。";refresh();}
    }
    private void stopExperiment(){
        try {startService(new Intent(this,TlsTransparentService.class).setAction("io.github.netcap.TLS_TRANSPARENT_STOP"));localNotice="已请求停止；等待服务报告规则清理与记录保存结果。";refresh();}
        catch(Exception e){localNotice="停止请求未能提交，请使用服务通知停止并检查规则清理结果。";refresh();}
    }
    private void refresh(){
        if(isDestroyed()||isFinishing())return;
        if(!palette.id.equals(ThemeUi.palette(this).id)){recreate();return;}
        SharedPreferences prefs=settings();int uid=prefs.getInt("uid",-1);String pkg=prefs.getString("package","");
        target.setText("工作台当前目标（只读）："+(pkg.isEmpty()?"尚未选择":pkg)+" · UID "+uid);
        JSONObject snapshot=TlsTransparentService.snapshot();String state=snapshot.optString("state","idle");
        boolean busy="starting".equals(state)||"running".equals(state)||"stopping".equals(state);
        boolean pending=SystemClock.elapsedRealtime()<submittedUntil&&"idle".equals(state);
        host.setEnabled(!busy&&!pending);address.setEnabled(!busy&&!pending);port.setEnabled(!busy&&!pending);consent.setEnabled(!busy&&!pending);
        start.setEnabled(!busy&&!pending);stop.setEnabled(busy||pending||"error".equals(state));
        String label="running".equals(state)?"服务报告运行中（仍需验证目标 TLS）":"starting".equals(state)?"正在启动真实实验":"stopping".equals(state)?"正在停止与清理":"error".equals(state)?"实验失败或需要检查":"未运行";
        String details=snapshot.optInt("listenPort")>0?"\n本机监听端口："+snapshot.optInt("listenPort"):"";
        if(!snapshot.optString("sessionId").isEmpty())details+="\n本次私有记录："+snapshot.optString("sessionId");
        if(!snapshot.optString("failureDetail").isEmpty())details+="\n"+snapshot.optString("failureDetail");
        if(snapshot.has("host"))details+="\n服务目标："+snapshot.optString("host")+" → "+snapshot.optString("address")+":"+snapshot.optInt("targetPort",snapshot.optInt("port",443));
        if(snapshot.has("uid"))details+="\n服务 UID："+snapshot.optInt("uid");
        if(snapshot.has("uploaded")&&snapshot.has("downloaded"))details+="\n客户端发送/服务器返回字节："+snapshot.optLong("uploaded")+" / "+snapshot.optLong("downloaded");
        status.setText(label+"\n服务状态："+state+"\n"+snapshot.optString("message","")+"\n"+localNotice+details
            +"\n本页不声明系统或客户端已信任 CA；运行状态不能证明 TLS 成功。");
    }
    @Override protected void onStart(){super.onStart();visible=true;handler.removeCallbacks(tick);handler.post(tick);}
    @Override protected void onStop(){visible=false;handler.removeCallbacksAndMessages(null);super.onStop();}
    @Override protected void onSaveInstanceState(Bundle state){
        state.putString("host",host.getText().toString());state.putString("address",address.getText().toString());state.putString("port",port.getText().toString());
        state.putBoolean("consent",consent.isChecked());state.putString("notice",localNotice);View focused=getCurrentFocus();state.putInt("focus",focused==null?-1:focused.getId());
        View root=findViewById(android.R.id.content);if(root instanceof android.view.ViewGroup){View scroll=((android.view.ViewGroup)root).getChildAt(0);state.putInt("scroll",scroll.getScrollY());}
        super.onSaveInstanceState(state);
    }
}
