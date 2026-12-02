package io.github.netcap.app;

import java.io.*;
import java.net.InetAddress;
import java.nio.*;
import java.nio.file.Files;
import java.util.*;

/** Read-only, bounded candidate correlation. Neither UID attribution nor TLS decryption. */
final class TlsPacketCorrelation {
    static final int MAX_EVENTS=4096, MAX_FLOWS=8192, MAX_RECORDS=100000, MAX_SAMPLES=8;
    static final long MAX_READ_BYTES=64L*1024*1024;
    interface Cancel { boolean isCancelled(); }
    enum Leg { DOWNSTREAM, UPSTREAM }
    static final class DirectionResult {
        long count, firstPacketId=-1, lastPacketId=-1;
        final List<Long> sampleIds=new ArrayList<>();
        void add(long id) { count++; if(firstPacketId<0)firstPacketId=id; else firstPacketId=Math.min(firstPacketId,id);
            lastPacketId=Math.max(lastPacketId,id); if(sampleIds.size()<MAX_SAMPLES)sampleIds.add(id); }
    }
    static final class LegResult {
        final long flowId; final Leg leg;
        boolean uncertain, reusedTuple;
        final DirectionResult forward=new DirectionResult(), reverse=new DirectionResult();
        String a,b; int ap,bp; long start,end;
        LegResult(long id,Leg l) {flowId=id;leg=l;}
    }
    static final class Result {
        long totalRecords, scannedRecords, readBytes, uniqueCandidates, ambiguousPackets, noMatchPackets, invalidRecords;
        boolean incomplete,cancelled,limited,truncated;
        final List<LegResult> legs=new ArrayList<>();
        String summary() {
            StringBuilder s=new StringBuilder("仅 TCP 精确端点与时间窗候选；不是认证关联、不是客户端 UID 归属，PCAP 密文未解密。\n"
                +"目标 UID 抓包过滤可能漏掉 NetCap 自身 upstream 与 loopback；不得为关联扩大抓包权限。\n");
            s.append("总记录=").append(totalRecords).append(" 扫描=").append(scannedRecords).append(" 原包读取字节=").append(readBytes)
                .append(" 唯一候选包=").append(uniqueCandidates).append(" 多匹配歧义包=").append(ambiguousPackets)
                .append(" 已扫描无候选包=").append(noMatchPackets).append(" 无效记录=").append(invalidRecords)
                .append("\nincomplete=").append(incomplete).append(" cancelled=").append(cancelled)
                .append(" limit=").append(limited).append(" truncated=").append(truncated).append('\n');
            if(incomplete||cancelled||limited)s.append("扫描不完整：不能将缺失数据或未扫描数据解释为无匹配。\n");
            int shown=0;
            for(LegResult l:legs) {
                if(shown++>=128){s.append("其余腿省略（输出上限128）\n");break;}
                s.append("flow #").append(l.flowId).append(' ').append(l.leg).append(" uncertain=").append(l.uncertain)
                    .append(" reusedTuple=").append(l.reusedTuple).append('\n');
                direction(s,"正向",l.forward);direction(s,"反向",l.reverse);
            }
            return s.toString();
        }
        private static void direction(StringBuilder s,String name,DirectionResult d) {
            s.append(name).append(" count=").append(d.count).append(" id范围=").append(d.firstPacketId).append("..").append(d.lastPacketId)
                .append(" samples=").append(d.sampleIds).append('\n');
        }
    }
    private static final class Flow {
        final long id; long min=Long.MAX_VALUE,max,last=-1,mono=-1; boolean bad,terminal,accepted;
        final LegResult down,up;
        Flow(long id){this.id=id;down=new LegResult(id,Leg.DOWNSTREAM);up=new LegResult(id,Leg.UPSTREAM);}
    }
    static Result scan(File captureSession,List<TlsFlowEvent> events,long beforeMillis,long afterMillis,Cancel cancel) throws IOException {
        if(beforeMillis<0||beforeMillis>5000||afterMillis<0||afterMillis>5000)throw new IllegalArgumentException("window must be 0..5000 ms");
        if(events==null)throw new IllegalArgumentException("events required");
        File session=safeSession(captureSession), index=safeChild(session,"packets.idx");
        Result out=new Result(); Map<Long,Flow> flows=new LinkedHashMap<>();
        int count=0;
        for(TlsFlowEvent e:events) {
            if(cancel!=null&&cancel.isCancelled()){out.cancelled=true;return out;}
            if(count++>=MAX_EVENTS){out.limited=out.truncated=true;break;}
            if(e==null){out.incomplete=true;continue;}
            Flow f=flows.get(e.flowId);
            if(f==null){if(flows.size()>=MAX_FLOWS){out.limited=out.truncated=true;break;}f=new Flow(e.flowId);flows.put(e.flowId,f);}
            if(e.epochMillis<f.last||e.monotonicNanos<f.mono||f.terminal)f.bad=true;
            f.last=e.epochMillis;f.mono=e.monotonicNanos;f.min=Math.min(f.min,e.epochMillis);f.max=Math.max(f.max,e.epochMillis);
            f.accepted|=e.stage==TlsFlowEvent.Stage.ACCEPTED;
            f.terminal|=e.stage==TlsFlowEvent.Stage.CLOSED||e.stage==TlsFlowEvent.Stage.FAILED;
            endpoint(f,f.down,e.clientAddress,e.clientPort,e.listenerAddress,e.listenerPort);
            endpoint(f,f.up,e.upstreamLocalAddress,e.upstreamLocalPort,e.upstreamRemoteAddress,e.upstreamRemotePort);
        }
        Map<String,List<LegResult>> tuples=new HashMap<>();
        for(Flow f:flows.values())for(LegResult l:Arrays.asList(f.down,f.up)) {
            l.start=Math.max(0,f.min-beforeMillis);l.end=f.max>Long.MAX_VALUE-afterMillis?Long.MAX_VALUE:f.max+afterMillis;
            l.uncertain=f.bad||!f.terminal||!f.accepted||l.a==null;
            out.legs.add(l);
            if(l.a!=null)tuples.computeIfAbsent(key(l.a,l.ap,l.b,l.bp),k->new ArrayList<>()).add(l);
        }
        for(List<LegResult> list:tuples.values())if(list.size()>1)for(LegResult l:list){l.reusedTuple=true;l.uncertain=true;}
        try(RandomAccessFile idx=new RandomAccessFile(index,"r"); PacketStore.RawReader rawReader=new PacketStore.RawReader(session)) {
            long length=idx.length();out.totalRecords=length/PacketStore.ROW;
            if(length%PacketStore.ROW!=0)out.incomplete=out.truncated=true;
            if(out.totalRecords==0) {
                File first=safeChild(session,PacketStore.segment(session,1).getName());
                // An empty index beside a partial/active PCAP cannot establish absence.
                if(!first.isFile()||first.length()!=24)out.incomplete=true;
            }
            SegmentCheck check=new SegmentCheck(session);
            try {
                for(long i=0;i<out.totalRecords;i++) {
                    if(cancel!=null&&cancel.isCancelled()){out.cancelled=true;break;}
                    if(out.scannedRecords>=MAX_RECORDS){out.limited=out.truncated=true;break;}
                    out.scannedRecords++;
                    PacketStore.Record r;
                    try {r=PacketStore.row(idx,session,i);}catch(IOException bad){out.invalidRecords++;out.incomplete=true;continue;}
                    if(out.readBytes+r.caplen+40>MAX_READ_BYTES){out.limited=out.truncated=true;break;}
                    // Account every read attempt conservatively, including PCAP headers.
                    out.readBytes+=r.caplen+40;
                    try {
                        check.verify(r);
                        byte[] raw=rawReader.read(r);
                        PacketStore.Record p=decodeTcp(raw);
                        if(p==null){out.noMatchPackets++;continue;}
                        if(p.proto!=r.proto||p.version!=r.version||p.sp!=r.sp||p.dp!=r.dp)throw new IOException("forged index tuple");
                        long time=r.seconds*1000+r.micros/1000;
                        List<LegResult> choices=tuples.get(key(p.src,p.sp,p.dst,p.dp));
                        int matches=0;
                        if(choices!=null)for(LegResult l:choices)if(time>=l.start&&time<=l.end)matches++;
                        if(matches==0){out.noMatchPackets++;continue;}
                        if(matches==1)out.uniqueCandidates++;else out.ambiguousPackets++;
                        for(LegResult l:choices)if(time>=l.start&&time<=l.end) {
                            if(matches>1)l.uncertain=true;
                            (p.src.equals(l.a)&&p.sp==l.ap?l.forward:l.reverse).add(r.id);
                        }
                    } catch(IOException bad){out.invalidRecords++;out.incomplete=true;out.truncated=true;}
                }
                if(!out.cancelled&&!out.limited&&check.hasUnindexedTail())out.incomplete=out.truncated=true;
            } finally {check.close();}
            if(idx.length()!=length)out.incomplete=true;
        }
        return out;
    }
    private static void endpoint(Flow f,LegResult l,String a,int ap,String b,int bp) {
        if(a.isEmpty()&&b.isEmpty())return;
        String na=numeric(a),nb=numeric(b);
        if(na==null||nb==null||ap<1||bp<1){f.bad=true;return;}
        if(l.a!=null&&(!l.a.equals(na)||!l.b.equals(nb)||l.ap!=ap||l.bp!=bp)){f.bad=true;return;}
        l.a=na;l.b=nb;l.ap=ap;l.bp=bp;
    }
    // No DNS: IPv4 is parsed locally; IPv6 reaches InetAddress only after colon/hex validation.
    private static String numeric(String s) {
        try {
            if(s==null||s.length()>64||s.indexOf('%')>=0)return null;
            if(s.indexOf(':')>=0){if(!s.matches("[0-9a-fA-F:.]+"))return null;return InetAddress.getByName(s).getHostAddress();}
            String[] parts=s.split("\\.",-1);if(parts.length!=4)return null;byte[] bytes=new byte[4];
            for(int i=0;i<4;i++){if(!parts[i].matches("[0-9]{1,3}"))return null;int n=Integer.parseInt(parts[i]);if(n>255)return null;bytes[i]=(byte)n;}
            return InetAddress.getByAddress(bytes).getHostAddress();
        }catch(Exception invalid){return null;}
    }
    private static String key(String a,int ap,String b,int bp) {
        String x=a+"/"+ap,y=b+"/"+bp;return x.compareTo(y)<=0?x+"|"+y:y+"|"+x;
    }
    private static File safeSession(File f)throws IOException {
        if(f==null)throw new IOException("capture path required");
        File absolute=f.getAbsoluteFile();
        if(!absolute.equals(f.getCanonicalFile())||!absolute.isDirectory())throw new IOException("capture canonical path mismatch");
        return absolute;
    }
    private static File safeChild(File root,String name)throws IOException {
        File f=new File(root,name);
        if(Files.isSymbolicLink(f.toPath())||!f.getCanonicalFile().equals(f.getAbsoluteFile())||!root.equals(f.getCanonicalFile().getParentFile()))
            throw new IOException("capture child escapes session");
        return f;
    }
    private static PacketStore.Record decodeTcp(byte[] p)throws IOException {
        if(p.length<1)throw new IOException("empty IP");
        int version=(p[0]>>>4)&15;
        if(version==4){if(p.length<20||(p[0]&15)<5||PacketStore.u16(p,2)<(p[0]&15)*4||PacketStore.u16(p,2)>p.length)throw new IOException("truncated IPv4");}
        else if(version==6){if(p.length<40||PacketStore.u16(p,4)==0||40+PacketStore.u16(p,4)>p.length)throw new IOException("truncated IPv6");}
        else throw new IOException("invalid IP");
        PacketStore.Record r=PacketStore.decode(p);
        if(r.proto!=6||(r.flags&1)!=0)return null;
        int end=version==4?PacketStore.u16(p,2):40+PacketStore.u16(p,4);
        int off=version==4?(p[0]&15)*4:40;
        if(version==6) {
            int proto=p[6]&255;
            for(int n=0;proto!=6&&n<12;n++) {
                if(off+2>end)throw new IOException("truncated extension");
                int size=proto==44?8:proto==51?((p[off+1]&255)+2)*4:((p[off+1]&255)+1)*8;
                proto=p[off]&255;off+=size;
            }
        }
        if(off+20>end)throw new IOException("truncated TCP");
        int tcpSize=((p[off+12]&255)>>>4)*4;
        if(tcpSize<20||off+tcpSize>end||r.sp==0||r.dp==0||r.payload!=off+tcpSize)throw new IOException("invalid TCP data offset");
        return r;
    }
    private static final class SegmentCheck implements Closeable {
        final File session; RandomAccessFile in; int segment=-1, lastSegment; long expectedOffset=40; boolean gapOrTail;
        SegmentCheck(File s){session=s;}
        void verify(PacketStore.Record r)throws IOException {
            if(in==null||segment!=r.segment){
                File file=safeChild(session,PacketStore.segment(session,r.segment).getName());
                if(in!=null&&in.length()!=expectedOffset-16)gapOrTail=true;
                if(r.segment!=lastSegment+1)gapOrTail=true;
                close();in=new RandomAccessFile(file,"r");segment=r.segment;lastSegment=r.segment;expectedOffset=40;
            }
            if(r.offset!=expectedOffset)gapOrTail=true;
            expectedOffset=r.offset+r.caplen+16;
            if(in.length()<24||r.offset<40||r.offset>in.length()||r.caplen>in.length()-r.offset)throw new IOException("unflushed/missing PCAP data");
            byte[] h=new byte[24];in.seek(0);in.readFully(h);ByteBuffer b=ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN);
            if(b.getInt(0)!=0xa1b2c3d4||b.getInt(20)!=101)throw new IOException("not normalized raw PCAP");
            byte[] rh=new byte[16];in.seek(r.offset-16);in.readFully(rh);b=ByteBuffer.wrap(rh).order(ByteOrder.LITTLE_ENDIAN);
            if((b.getInt(0)&0xffffffffL)!=r.seconds||b.getInt(4)!=r.micros||b.getInt(8)!=r.caplen||b.getInt(12)!=r.wirelen
                ||r.micros<0||r.micros>=1000000||r.id<1)throw new IOException("index/PCAP header mismatch");
        }
        boolean hasUnindexedTail()throws IOException {
            if(in!=null&&in.length()!=expectedOffset-16)gapOrTail=true;
            // An entirely unindexed next segment also means the capture was ahead of its index.
            if(lastSegment>0&&safeChild(session,PacketStore.segment(session,lastSegment+1).getName()).exists())gapOrTail=true;
            return gapOrTail;
        }
        public void close()throws IOException {if(in!=null){in.close();in=null;}segment=-1;}
    }
}
