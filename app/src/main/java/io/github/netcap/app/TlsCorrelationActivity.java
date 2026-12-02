package io.github.netcap.app;

import android.app.*;
import android.content.*;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

/** User-confirmed private socket evidence -> read-only PCAP candidate search. Not UID proof. */
public final class TlsCorrelationActivity extends Activity {
    private final ExecutorService io=Executors.newSingleThreadExecutor();
    private final Handler main=new Handler(Looper.getMainLooper());
    private volatile boolean destroyed;
    private Future<?> task;
    private int generation;
    private HomeStyle style;private ThemePalette palette;
    private TextView output;private Button choose,cancel;
    private String id;
    @Override public void onCreate(Bundle state) {
        setTheme(ThemeUi.app(this));super.onCreate(state);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        id=getIntent().getStringExtra("sessionId");style=new HomeStyle(this);palette=ThemeUi.palette(this);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(palette.bg);
        scroll.setOnApplyWindowInsetsListener((v,in)->{android.graphics.Insets s=in.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
            v.setPadding(s.left+style.dp(16),s.top+style.dp(12),s.right+style.dp(16),s.bottom+style.dp(24));return in;});
        FrameLayout frame=new FrameLayout(this);scroll.addView(frame);LinearLayout body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);
        frame.addView(body,new FrameLayout.LayoutParams(-1,-2,Gravity.TOP|Gravity.CENTER_HORIZONTAL));
        frame.addOnLayoutChangeListener((v,a,b,c,d,e,f,g,h)->{int w=Math.min(frame.getWidth(),style.dp(640));if(body.getLayoutParams().width!=w){body.getLayoutParams().width=w;body.requestLayout();}});
        add(body,style.action("返回 · 取消未完成扫描",palette.accent,this::finish));
        add(body,style.title("PCAP 候选关联",24,palette.text));
        add(body,style.text("仅比较真实 TCP 端点与时间窗口，不证明应用 UID。候选包仍是密文，不是已解密正文；过滤抓包可能缺少上游或 loopback。",14,palette.warning));
        add(body,style.text("本页会按你的选择验证此私有 TLS 记录并读取一个已停止的本机抓包会话。只在内存显示有界结果，不修改 PCAP、不导出正文、不发送到 MCP。缺终止、时间异常、端口重用和多个流匹配会明确保留不确定性。",13,palette.muted));
        choose=style.button("确认并选择已停止的抓包会话",false);choose.setId(1521);choose.setOnClickListener(v->confirm());add(body,choose);
        cancel=style.button("取消扫描",false);cancel.setId(1522);cancel.setEnabled(false);cancel.setOnClickListener(v->{generation++;if(task!=null)task.cancel(true);busy(false);output.setText("已请求取消；未修改任何会话。");});add(body,cancel);
        output=style.text("尚未读取私有连接证据或 PCAP。",13,palette.text);output.setId(1523);add(body,output);
        setContentView(scroll);scroll.requestApplyInsets();
    }
    private void add(LinearLayout parent,View child){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.topMargin=style.dp(12);parent.addView(child,p);}
    private void confirm(){new AlertDialog.Builder(this).setTitle("读取敏感连接元信息？")
        .setMessage("将解密验证所选私有日志以提取端点/时间等连接证据（正文只验证后丢弃，不显示），并扫描你随后选择的 PCAP。结果可能包含目标地址与包编号。不会上传、重放或修改流量。")
        .setNegativeButton("取消",null).setPositiveButton("选择抓包会话",(d,w)->list()).show();}
    private void list(){final int token=++generation;busy(true);output.setText("正在枚举已注册目录…");task=io.submit(()->{
        List<File> found=new ArrayList<>();List<String> names=new ArrayList<>();String error=null;boolean limited=false;
        try {
            LinkedHashSet<File> roots=new LinkedHashSet<>();File ext=getExternalFilesDir(null);if(ext!=null)roots.add(new File(ext,"captures"));
            android.content.SharedPreferences prefs=getSharedPreferences("settings",0);
            String selected=prefs.getString("directory","");if(!selected.isEmpty())roots.add(new File(selected));
            for(String root:prefs.getStringSet("roots",Collections.emptySet()))roots.add(new File(root));
            int rootsVisited=0;
            for(File root:roots){
                if(++rootsVisited>32 || found.size()>=100){limited=true;break;}
                if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                File canonical=root.getCanonicalFile();if(!root.getAbsoluteFile().toPath().normalize().toFile().equals(canonical))continue;
                if(new File(canonical,"packets.idx").isFile())addCapture(found,canonical);
                if(!canonical.isDirectory())continue;
                List<File> children=new ArrayList<>();
                try(java.nio.file.DirectoryStream<java.nio.file.Path> stream=java.nio.file.Files.newDirectoryStream(canonical.toPath())) {
                    for(java.nio.file.Path path:stream){
                        if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                        if(children.size()>=2000){limited=true;break;}children.add(path.toFile());
                    }
                }
                children.sort((a,b)->Long.compare(b.lastModified(),a.lastModified()));
                for(File child:children){if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();if(found.size()>=100){limited=true;break;}if(child.isDirectory()&&child.getCanonicalFile().equals(child.getAbsoluteFile())&&new File(child,"packets.idx").isFile())addCapture(found,child);}
            }
            for(File file:found)names.add(file.getName()+" · "+PacketStore.count(file)+" 包");
        }catch(Exception e){error="目录不可读或枚举取消；没有修改数据。";}
        final boolean capped=limited;
        final String failure=error;main.post(()->{if(destroyed||isFinishing()||token!=generation)return;busy(false);if(failure!=null){output.setText(failure);return;}
            if(found.isEmpty()){output.setText("未找到可读的已停止抓包会话。请先在工作台保存原始会话；本功能不自动放宽采集 UID。");return;}
            output.setText(capped?"目录枚举达到上限：最多32根目录、每根2000条目、100会话；列表并非全部历史。":"请选择要只读扫描的会话；尚未读取私有连接记录。");
            String[] labels=names.toArray(new String[0]);
            new AlertDialog.Builder(this).setTitle("选择会话（最多100个，仅根目录及一级子目录）").setItems(labels,(d,which)->scan(found.get(which))).setNegativeButton("取消",null).show();});
    });}
    private static void addCapture(List<File> found,File file)throws IOException {
        File canonical=file.getCanonicalFile();
        if(CaptureService.activeSession!=null&&canonical.equals(CaptureService.activeSession.getCanonicalFile())&&(CaptureService.active||CaptureService.stopping))return;
        if(!found.contains(canonical))found.add(canonical);
    }
    private void scan(File capture){final int token=++generation;busy(true);output.setText("验证私有连接记录并扫描候选包…");task=io.submit(()->{String text;
        try {
            if(CaptureService.activeSession!=null && capture.getCanonicalFile().equals(CaptureService.activeSession.getCanonicalFile())
                    && (CaptureService.active||CaptureService.stopping))throw new IOException("capture active");
            AndroidTlsSessionStore.Evidence evidence=AndroidTlsSessionStore.evidence(getApplicationContext(),id);
            TlsPacketCorrelation.Result result=TlsPacketCorrelation.scan(capture,evidence.events,1000,1000,()->Thread.currentThread().isInterrupted()||destroyed);
            text="所选抓包："+capture.getName()+"\n私有记录认证结束："+evidence.authenticatedEnd+"；记录截断："+evidence.truncated+"\n"
                +(evidence.authenticatedEnd&&!evidence.truncated?"":"警告：私有证据不完整，任何关联仅供候选定位。\n")+result.summary();
        }catch(Exception failure){text="无法完成关联：会话仍在记录、文件不可读/已改变、格式或认证失败，或扫描已取消。没有得到匹配不表示无流量；原始文件未修改。";}
        final String answer=text;main.post(()->{if(!destroyed&&!isFinishing()&&token==generation){busy(false);output.setText(answer);}});});}
    private void busy(boolean yes){choose.setEnabled(!yes);cancel.setEnabled(yes);}
    @Override public void finish(){generation++;if(task!=null)task.cancel(true);main.removeCallbacksAndMessages(null);super.finish();}
    @Override protected void onDestroy(){destroyed=true;if(task!=null)task.cancel(true);main.removeCallbacksAndMessages(null);io.shutdownNow();super.onDestroy();}
}
