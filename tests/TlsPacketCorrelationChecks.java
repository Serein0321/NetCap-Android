package io.github.netcap.app;

import java.io.*;
import java.nio.*;
import java.nio.file.*;
import java.net.InetAddress;
import java.util.*;

/** Dynamic on-disk PCAP + fixed 64-byte index checks; no Android/device/network use. */
public final class TlsPacketCorrelationChecks {
    static int checks;
    static final long T=1700000000000L;
    static void ok(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
    static TlsFlowEvent event(long id,long time,TlsFlowEvent.Stage stage,String a,int ap,String b,int bp)throws Exception {
        return eventWithUpstream(id,time,stage,a,ap,b,bp,"",0,"",0);
    }
    static TlsFlowEvent eventWithUpstream(long id,long time,TlsFlowEvent.Stage stage,String a,int ap,String b,int bp,String ua,int up,String ra,int rp)throws Exception {
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();DataOutputStream o=new DataOutputStream(bytes);
        o.writeInt(1);o.writeLong(id);o.writeLong(time);o.writeLong(time*1000000);o.writeByte(stage.ordinal());o.writeByte(0);
        o.writeUTF("example.test");o.writeInt(443);o.writeUTF(a);o.writeInt(ap);o.writeUTF(b);o.writeInt(bp);
        o.writeUTF(ua);o.writeInt(up);o.writeUTF(ra);o.writeInt(rp);
        for(int i=0;i<4;i++)o.writeUTF("");return TlsFlowEvent.decode(bytes.toByteArray());
    }
    static List<TlsFlowEvent> flow(long id,long start,long end,String a,int ap,String b,int bp)throws Exception {
        return Arrays.asList(event(id,start,TlsFlowEvent.Stage.ACCEPTED,a,ap,b,bp),event(id,end,TlsFlowEvent.Stage.CLOSED,a,ap,b,bp));
    }
    static byte[] packet(String a,int ap,String b,int bp)throws Exception {
        byte[] aa=InetAddress.getByName(a).getAddress(),bb=InetAddress.getByName(b).getAddress();boolean v6=aa.length==16;
        int h=v6?40:20;byte[] p=new byte[h+20];p[0]=(byte)(v6?0x60:0x45);
        if(v6){p[4]=0;p[5]=20;p[6]=6;System.arraycopy(aa,0,p,8,16);System.arraycopy(bb,0,p,24,16);}
        else {p[2]=0;p[3]=40;p[9]=6;System.arraycopy(aa,0,p,12,4);System.arraycopy(bb,0,p,16,4);}
        p[h]=(byte)(ap>>8);p[h+1]=(byte)ap;p[h+2]=(byte)(bp>>8);p[h+3]=(byte)bp;p[h+12]=0x50;return p;
    }
    static final class Fixture implements AutoCloseable {
        final File dir;final OutputStream pcap,idx;long offset=24,id;
        Fixture(File root,String name)throws Exception {
            dir=new File(root,name).getCanonicalFile();if(!dir.mkdirs())throw new IOException("mkdir "+dir);
            pcap=new FileOutputStream(PacketStore.segment(dir,1));idx=new FileOutputStream(new File(dir,"packets.idx"));
            ByteBuffer b=ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);b.putInt(0xa1b2c3d4).putShort((short)2).putShort((short)4).putInt(0).putInt(0).putInt(262144).putInt(101);pcap.write(b.array());
        }
        void add(long time,byte[] p,boolean forge)throws Exception {
            PacketStore.Record r=PacketStore.decode(p);r.id=++id;r.seconds=time/1000;r.micros=(int)(time%1000)*1000;r.segment=1;r.offset=offset+16;r.caplen=r.wirelen=p.length;
            ByteBuffer b=ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);b.putInt((int)r.seconds).putInt(r.micros).putInt(p.length).putInt(p.length);pcap.write(b.array());pcap.write(p);
            if(forge)r.sp++;PacketStore.writeRow(idx,r);offset+=16+p.length;
        }
        public void close()throws IOException{pcap.close();idx.close();}
    }
    static TlsPacketCorrelation.Result scan(File f,List<TlsFlowEvent> e)throws Exception{return TlsPacketCorrelation.scan(f,e,100,100,()->false);}
    public static void main(String[] args)throws Exception {
        File root=Files.createTempDirectory("netcap-correlation-").toFile().getCanonicalFile();
        String a="192.0.2.1",b="198.51.100.2";byte[] p=packet(a,12345,b,443);
        List<TlsFlowEvent> events=flow(1,T,T+1000,a,12345,b,443);
        Fixture empty=new Fixture(root,"empty-active");empty.close();
        try(RandomAccessFile f=new RandomAccessFile(PacketStore.segment(empty.dir,1),"rw")){f.setLength(0);}
        ok(scan(empty.dir,events).incomplete,"empty unflushed PCAP is incomplete");
        Fixture basic=new Fixture(root,"basic");
        basic.add(T-101,p,false);basic.add(T-100,p,false);basic.add(T+1100,packet(b,443,a,12345),false);basic.add(T+1101,p,false);basic.close();
        TlsPacketCorrelation.Result r=scan(basic.dir,events);
        ok(r.scannedRecords==4&&r.uniqueCandidates==2&&r.noMatchPackets==2,"inclusive wall window boundaries");
        ok(r.legs.get(0).forward.count==1&&r.legs.get(0).reverse.count==1,"IPv4 reverse direction");
        ok(!r.incomplete&&!r.legs.get(0).uncertain,"complete lifecycle");
        ok(r.legs.get(0).forward.firstPacketId==2&&r.legs.get(0).reverse.sampleIds.equals(Arrays.asList(3L)),"id range and samples");
        ok(r.summary().contains("不是认证关联")&&r.summary().contains("UID")&&r.summary().contains("未解密"),"honest bounded summary");
        Fixture ipv6=new Fixture(root,"ipv6");ipv6.add(T,packet("2001:db8::1",12345,"2001:db8::2",443),false);ipv6.close();
        ok(scan(ipv6.dir,flow(2,T,T+1,"2001:0db8:0:0:0:0:0:1",12345,"2001:db8::2",443)).uniqueCandidates==1,"IPv6 numeric normalization");
        List<TlsFlowEvent> upstream=Arrays.asList(
            eventWithUpstream(7,T,TlsFlowEvent.Stage.ACCEPTED,"127.0.0.1",2222,"127.0.0.1",8443,a,12345,b,443),
            eventWithUpstream(7,T+1000,TlsFlowEvent.Stage.CLOSED,"127.0.0.1",2222,"127.0.0.1",8443,a,12345,b,443));
        r=scan(basic.dir,upstream);ok(r.legs.get(1).forward.count==1&&r.legs.get(1).reverse.count==1&&r.legs.get(0).forward.count==0,"upstream leg distinct from downstream");
        List<TlsFlowEvent> reuse=new ArrayList<>(events);reuse.addAll(flow(2,T,T+1000,a,12345,b,443));r=scan(basic.dir,reuse);
        ok(r.ambiguousPackets==2&&r.uniqueCandidates==0&&r.legs.get(0).reusedTuple,"same tuple concurrent flows ambiguous");
        reuse=new ArrayList<>(events);reuse.addAll(flow(2,T+10000,T+11000,a,12345,b,443));r=scan(basic.dir,reuse);
        ok(r.uniqueCandidates==2&&r.legs.get(0).uncertain&&r.legs.get(0).reusedTuple,"non-overlap reuse still uncertain");
        r=scan(basic.dir,Arrays.asList(events.get(0)));ok(r.legs.get(0).uncertain,"missing terminal uncertain");
        r=scan(basic.dir,Arrays.asList(events.get(1),events.get(0)));ok(r.legs.get(0).uncertain,"backward event time uncertain");
        Fixture forged=new Fixture(root,"forged");forged.add(T,p,true);forged.close();r=scan(forged.dir,events);
        ok(r.invalidRecords==1&&r.uniqueCandidates==0&&r.incomplete,"index forged ports rejected by raw");
        Fixture shortRaw=new Fixture(root,"unflushed");shortRaw.add(T,p,false);shortRaw.close();
        try(RandomAccessFile f=new RandomAccessFile(PacketStore.segment(shortRaw.dir,1),"rw")){f.setLength(45);}
        r=scan(shortRaw.dir,events);ok(r.incomplete&&r.truncated&&r.noMatchPackets==0,"unflushed active PCAP not false no-match");
        Fixture missing=new Fixture(root,"missing");missing.add(T,p,false);missing.close();Files.delete(PacketStore.segment(missing.dir,1).toPath());
        r=scan(missing.dir,events);ok(r.incomplete&&r.invalidRecords==1,"missing segment reported incomplete");
        Fixture partialIndex=new Fixture(root,"partial-index");partialIndex.add(T,p,false);partialIndex.close();
        try(OutputStream out=new FileOutputStream(new File(partialIndex.dir,"packets.idx"),true)){out.write(7);}
        r=scan(partialIndex.dir,events);ok(r.incomplete&&r.truncated&&r.uniqueCandidates==1,"partial 64 byte index");
        r=TlsPacketCorrelation.scan(basic.dir,events,0,0,()->true);ok(r.cancelled&&r.scannedRecords==0,"immediate cancellation");
        final int[] polls={0};r=TlsPacketCorrelation.scan(basic.dir,events,0,0,()->++polls[0]>3);
        ok(r.cancelled&&r.scannedRecords==1,"mid scan cancellation");
        boolean rejected=false;try{scan(new File(basic.dir,".."+File.separator+"basic"),events);}catch(IOException expected){rejected=true;}ok(rejected,"canonical traversal rejected");
        rejected=false;try{TlsPacketCorrelation.scan(basic.dir,events,5001,0,()->false);}catch(IllegalArgumentException expected){rejected=true;}ok(rejected,"5 second maximum window");
        List<TlsFlowEvent> many=new ArrayList<>();for(int i=0;i<TlsPacketCorrelation.MAX_EVENTS+1;i++)many.add(events.get(0));
        r=scan(basic.dir,many);ok(r.limited&&r.truncated,"event limit");
        Fixture samples=new Fixture(root,"samples");for(int i=0;i<30;i++)samples.add(T,p,false);samples.close();r=scan(samples.dir,events);
        ok(r.legs.get(0).forward.count==30&&r.legs.get(0).forward.sampleIds.size()==8,"bounded samples");
        Fixture recordLimit=new Fixture(root,"records");for(int i=0;i<TlsPacketCorrelation.MAX_RECORDS+1;i++)recordLimit.add(T,p,false);recordLimit.close();r=scan(recordLimit.dir,events);
        ok(r.scannedRecords==100000&&r.limited&&r.uniqueCandidates==100000,"record scan limit");
        Fixture byteLimit=new Fixture(root,"bytes");byte[] large=Arrays.copyOf(p,262144); // Valid IP length stays 40; caplen consumes budget.
        for(int i=0;i<257;i++)byteLimit.add(T,large,false);byteLimit.close();r=scan(byteLimit.dir,events);
        ok(r.limited&&r.readBytes<=TlsPacketCorrelation.MAX_READ_BYTES&&r.scannedRecords<257,"raw byte budget");
        Fixture invalidIp=new Fixture(root,"invalid-ip");byte[] bad=p.clone();bad[3]=100;invalidIp.add(T,bad,false);invalidIp.close();r=scan(invalidIp.dir,events);
        ok(r.incomplete&&r.uniqueCandidates==0,"raw IP length validation");
        Fixture headerForge=new Fixture(root,"header-forge");headerForge.add(T,p,false);headerForge.close();
        try(RandomAccessFile f=new RandomAccessFile(new File(headerForge.dir,"packets.idx"),"rw")){f.seek(8);f.write(new byte[8]);}
        r=scan(headerForge.dir,events);ok(r.incomplete&&r.uniqueCandidates==0,"index timestamp validated against PCAP");
        Fixture nonTcp=new Fixture(root,"udp");byte[] udp=p.clone();udp[9]=17;nonTcp.add(T,udp,false);nonTcp.close();r=scan(nonTcp.dir,events);
        ok(r.uniqueCandidates==0&&r.noMatchPackets==1,"TCP only no endpoint approximation");
        Fixture tail=new Fixture(root,"unindexed-tail");tail.add(T,p,false);tail.close();
        try(OutputStream o=new FileOutputStream(PacketStore.segment(tail.dir,1),true)){o.write(new byte[9]);}
        r=scan(tail.dir,events);ok(r.incomplete&&r.truncated&&r.uniqueCandidates==1,"nonempty index with unindexed raw tail");
        Fixture next=new Fixture(root,"unindexed-segment");next.add(T,p,false);next.close();
        Files.write(PacketStore.segment(next.dir,2).toPath(),new byte[24]);
        r=scan(next.dir,events);ok(r.incomplete&&r.truncated,"entire next segment unindexed");
        for(int size:new int[]{0,4,15}) {
            Fixture tcp=new Fixture(root,"tcp-size-"+size);byte[] malformed=p.clone();malformed[32]=(byte)(size<<4);tcp.add(T,malformed,false);tcp.close();
            r=scan(tcp.dir,events);ok(r.incomplete&&r.uniqueCandidates==0,"malformed TCP data offset "+size);
        }
        Fixture negative=new Fixture(root,"negative-caplen");negative.add(T,p,false);negative.close();
        try(RandomAccessFile f=new RandomAccessFile(new File(negative.dir,"packets.idx"),"rw")){f.seek(32);f.writeInt(-1);}
        r=scan(negative.dir,events);ok(r.incomplete&&r.invalidRecords==1,"negative caplen rejected by row");
        // A symlink is tested when this host permits creating it (Windows often requires developer mode).
        String symlink="not supported";
        try {File alias=new File(root,"alias");Files.createSymbolicLink(alias.toPath(),basic.dir.toPath());rejected=false;try{scan(alias,events);}catch(IOException expected){rejected=true;}ok(rejected,"symlink session escape");symlink="passed";}
        catch(UnsupportedOperationException|FileSystemException unavailable){symlink="unavailable: "+unavailable.getClass().getSimpleName();}
        System.out.println("TlsPacketCorrelationChecks: "+checks+" checks passed; symlink="+symlink+"; fixtures="+root);
    }
}
