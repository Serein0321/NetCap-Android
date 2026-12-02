package io.github.netcap.app;

import java.io.*;
import java.net.Socket;

/** Evidence from this proxy's own sockets; never app-UID attribution or a PCAP match. */
final class TlsFlowEvent {
    enum Stage { ACCEPTED, UPSTREAM_VERIFIED, TLS_READY, CLOSED, FAILED }
    enum Outcome { NONE, STREAMS_ENDED, PROXY_STOPPED, CONNECT_REJECTED, IO_OR_TLS_FAILURE }
    final long flowId, epochMillis, monotonicNanos;
    final Stage stage;
    final Outcome outcome;
    final String host, clientAddress, listenerAddress, upstreamLocalAddress, upstreamRemoteAddress;
    final int targetPort, clientPort, listenerPort, upstreamLocalPort, upstreamRemotePort;
    final String upstreamTls, downstreamTls, upstreamAlpn, downstreamAlpn;

    TlsFlowEvent(long id, Stage stage, Outcome outcome, String host, int targetPort,
            Socket client, Socket upstream, String upTls, String downTls, String upAlpn, String downAlpn) {
        this(id, System.currentTimeMillis(), System.nanoTime(), stage, outcome, host, targetPort,
            remote(client), remotePort(client), local(client), localPort(client),
            local(upstream), localPort(upstream), remote(upstream), remotePort(upstream), upTls, downTls, upAlpn, downAlpn);
    }
    private TlsFlowEvent(long id, long time, long mono, Stage stage, Outcome outcome, String host, int port,
            String ca, int cp, String la, int lp, String ua, int up, String ra, int rp,
            String ut, String dt, String ualpn, String dalpn) {
        if (id <= 0 || time <= 0 || stage == null || outcome == null || !LoopbackTlsProxy.validTargetHost(host)
                || port < 1 || port > 65535) throw new IllegalArgumentException("invalid flow event");
        checkEndpoint(ca,cp); checkEndpoint(la,lp); checkEndpoint(ua,up); checkEndpoint(ra,rp);
        checkTls(ut); checkTls(dt); checkAlpn(ualpn); checkAlpn(dalpn);
        flowId=id; epochMillis=time; monotonicNanos=mono; this.stage=stage; this.outcome=outcome;
        this.host=host; targetPort=port; clientAddress=ca; clientPort=cp; listenerAddress=la; listenerPort=lp;
        upstreamLocalAddress=ua; upstreamLocalPort=up; upstreamRemoteAddress=ra; upstreamRemotePort=rp;
        upstreamTls=ut; downstreamTls=dt; upstreamAlpn=ualpn; downstreamAlpn=dalpn;
    }
    private static String remote(Socket s) { return s==null || s.getInetAddress()==null ? "" : s.getInetAddress().getHostAddress(); }
    private static String local(Socket s) { return s==null || !s.isBound() ? "" : s.getLocalAddress().getHostAddress(); }
    private static int remotePort(Socket s) { return s==null || !s.isConnected() ? 0 : s.getPort(); }
    private static int localPort(Socket s) { return s==null || !s.isBound() ? 0 : s.getLocalPort(); }
    private static void checkEndpoint(String address, int port) {
        if (address==null || port<0 || port>65535 || address.length()>64
                || (!address.isEmpty() && !address.matches("[0-9A-Fa-f:.%]+"))
                || address.isEmpty() != (port==0)) throw new IllegalArgumentException("invalid numeric endpoint");
    }
    private static void checkTls(String p) {
        if (!"".equals(p) && !"TLSv1.2".equals(p) && !"TLSv1.3".equals(p)) throw new IllegalArgumentException("invalid TLS evidence");
    }
    private static void checkAlpn(String p) {
        if (!"".equals(p) && !"http/1.1".equals(p)) throw new IllegalArgumentException("invalid ALPN evidence");
    }
    TlsFlowEvent terminal(Outcome result) {
        return new TlsFlowEvent(flowId,System.currentTimeMillis(),System.nanoTime(),
            result==Outcome.STREAMS_ENDED || result==Outcome.PROXY_STOPPED ? Stage.CLOSED : Stage.FAILED,
            result,host,targetPort,clientAddress,clientPort,listenerAddress,listenerPort,upstreamLocalAddress,
            upstreamLocalPort,upstreamRemoteAddress,upstreamRemotePort,upstreamTls,downstreamTls,upstreamAlpn,downstreamAlpn);
    }
    byte[] encode() throws IOException {
        ByteArrayOutputStream bytes=new ByteArrayOutputStream(); DataOutputStream out=new DataOutputStream(bytes);
        out.writeInt(1); out.writeLong(flowId); out.writeLong(epochMillis); out.writeLong(monotonicNanos);
        out.writeByte(stage.ordinal()); out.writeByte(outcome.ordinal()); out.writeUTF(host); out.writeInt(targetPort);
        out.writeUTF(clientAddress); out.writeInt(clientPort); out.writeUTF(listenerAddress); out.writeInt(listenerPort);
        out.writeUTF(upstreamLocalAddress); out.writeInt(upstreamLocalPort); out.writeUTF(upstreamRemoteAddress); out.writeInt(upstreamRemotePort);
        out.writeUTF(upstreamTls); out.writeUTF(downstreamTls); out.writeUTF(upstreamAlpn); out.writeUTF(downstreamAlpn); out.flush();
        byte[] result=bytes.toByteArray(); if(result.length>2048)throw new IOException("flow metadata limit"); return result;
    }
    static TlsFlowEvent decode(byte[] bytes) throws IOException {
        if(bytes==null || bytes.length>2048)throw new IOException("flow metadata limit");
        try {
            DataInputStream in=new DataInputStream(new ByteArrayInputStream(bytes));
            if(in.readInt()!=1)throw new IOException("unknown flow schema");
            long id=in.readLong(), time=in.readLong(), mono=in.readLong();
            int stage=in.readUnsignedByte(), outcome=in.readUnsignedByte();
            if(stage>=Stage.values().length || outcome>=Outcome.values().length)throw new IOException("unknown flow stage");
            TlsFlowEvent event=new TlsFlowEvent(id,time,mono,Stage.values()[stage],Outcome.values()[outcome],
                in.readUTF(),in.readInt(),in.readUTF(),in.readInt(),in.readUTF(),in.readInt(),
                in.readUTF(),in.readInt(),in.readUTF(),in.readInt(),in.readUTF(),in.readUTF(),in.readUTF(),in.readUTF());
            if(in.read()!=-1)throw new IOException("trailing flow metadata"); return event;
        } catch (IllegalArgumentException bad) {throw new IOException("invalid flow evidence",bad);}
    }
    String display() {
        return "连接 #"+flowId+" · "+stage+" / "+outcome+" · epochMs="+epochMillis+" monoNs="+monotonicNanos
            +"\n声明目标："+host+":"+targetPort
            +"\n下游实际 TCP："+endpoint(clientAddress,clientPort)+" → "+endpoint(listenerAddress,listenerPort)
            +"\n上游实际 TCP："+endpoint(upstreamLocalAddress,upstreamLocalPort)+" → "+endpoint(upstreamRemoteAddress,upstreamRemotePort)
            +"\nTLS 上游/下游："+upstreamTls+" / "+downstreamTls+"；ALPN："+upstreamAlpn+" / "+downstreamAlpn
            +"\n仅代理自有 socket 证据：未确认客户端 UID，未与 PCAP 匹配。\n";
    }
    private static String endpoint(String address,int port) {return address.isEmpty()?"未建立":(address.indexOf(':')>=0?"["+address+"]":address)+":"+port;}
}
