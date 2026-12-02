package io.github.netcap.app;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Private bounded encrypted byte log; authenticated terminal record, not an HTTP database. */
final class AndroidTlsSessionStore implements Closeable {
    private static final String ALIAS = "netcap.tls.records.v1";
    private static final int MAGIC = 0x4e545333, LEGACY_MAGIC = 0x4e545332, FOOTER_RESERVE = 128;
    private static final long LIMIT = 16L * 1024 * 1024;
    private static final long GLOBAL_LIMIT = 128L * 1024 * 1024, MIN_FREE = 64L * 1024 * 1024;
    private static final Object QUOTA_LOCK = new Object();
    private static final Set<String> ACTIVE = new HashSet<>();
    private final String id;
    private final File base;
    private final DataOutputStream output;
    private final FileOutputStream file;
    private final SecretKey key;
    private long sequence, bytes, plaintextBytes;
    private boolean closed, failed;
    private volatile boolean truncated;

    AndroidTlsSessionStore(Context context) throws Exception {
        id = UUID.randomUUID().toString(); base = directory(context); key = key(true);
        synchronized (QUOTA_LOCK) {
            if (!base.isDirectory() && !base.mkdirs()) throw new IOException("private session directory unavailable");
            quota(base, 4 + FOOTER_RESERVE, true);
            File target = new File(base, id + ".tlse");
            if (!target.createNewFile()) throw new IOException("session collision");
            FileOutputStream opened = new FileOutputStream(target);
            DataOutputStream stream = new DataOutputStream(new BufferedOutputStream(opened));
            try { stream.writeInt(MAGIC); stream.flush(); }
            catch (IOException error) { try { stream.close(); } catch (IOException ignored) {} throw error; }
            file = opened; output = stream; bytes = 4; ACTIVE.add(id);
        }
    }
    String id() { return id; }
    boolean truncated() { return truncated; }
    void markIncomplete() { truncated=true; }

    synchronized void append(long flowId, boolean outbound, byte[] plain) throws IOException {
        appendRecord(flowId,outbound?1:0,plain);
    }
    synchronized void append(TlsFlowEvent event) throws IOException {
        byte[] encoded=event.encode();
        try {appendRecord(event.flowId,3,encoded);} finally {Arrays.fill(encoded,(byte)0);}
    }
    private void appendRecord(long flowId,int kind,byte[] plain) throws IOException {
        if (failed) throw new IOException("TLS recorder failed permanently");
        if (closed) throw new IOException("TLS recorder closed");
        if (plain == null || plain.length == 0) return;
        if (flowId <= 0) throw new IOException("invalid flow id");
        long physical = 49L + plain.length;
        if (plain.length > 8192 || bytes + physical + FOOTER_RESERVE > LIMIT) { truncated = true; return; }
        synchronized (QUOTA_LOCK) {
            try { quota(base, physical + FOOTER_RESERVE, false); }
            catch (IOException quota) { truncated = true; return; }
            try { writeRecord(flowId, kind, plain); plaintextBytes += plain.length; }
            catch (Exception error) {
                failed = true; truncated = true; closed = true;
                try { output.close(); } catch (IOException ignored) {}
                ACTIVE.remove(id);
                throw new IOException("private TLS record failed permanently", error);
            }
        }
    }
    private void writeRecord(long flowId, int kind, byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        cipher.updateAAD(aad(id, sequence, flowId, kind, MAGIC));
        byte[] sealed = cipher.doFinal(plain);
        byte[] iv = cipher.getIV();
        if (iv.length != 12) throw new IOException("unexpected GCM IV length");
        output.writeInt(sealed.length); output.writeLong(sequence); output.writeLong(flowId); output.writeByte(kind);
        output.write(iv); output.write(sealed); output.flush();
        sequence++; bytes += 33L + sealed.length;
    }
    @Override public synchronized void close() throws IOException {
        if (closed) return;
        closed = true;
        try {
            if (!failed) {
                ByteArrayOutputStream raw = new ByteArrayOutputStream();
                DataOutputStream footer = new DataOutputStream(raw);
                footer.writeLong(sequence); footer.writeLong(plaintextBytes); footer.writeBoolean(truncated); footer.flush();
                byte[] plain = raw.toByteArray();
                try { synchronized (QUOTA_LOCK) { quota(base, FOOTER_RESERVE, false); writeRecord(0, 2, plain); } }
                finally { Arrays.fill(plain, (byte)0); }
            }
            output.flush(); file.getFD().sync();
        } catch (Exception error) { failed = true; truncated = true; throw new IOException("TLS log has no authenticated completion", error); }
        finally { try { output.close(); } finally { synchronized (QUOTA_LOCK) { ACTIVE.remove(id); } } }
    }
    static boolean deleteSession(Context context, String id) throws IOException {
        if (id == null || !id.matches("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"))
            throw new IOException("invalid session id");
        synchronized (QUOTA_LOCK) {
            if (ACTIVE.contains(id)) throw new IOException("session still active");
            File root = directory(context).getCanonicalFile();
            File requested = new File(root, id + ".tlse");
            File target = requested.getCanonicalFile();
            if (!target.equals(requested) || !root.equals(target.getParentFile())) throw new IOException("session path escaped private directory");
            if (!target.exists()) return false;
            if (!target.isFile() || !target.delete()) throw new IOException("session deletion failed");
            return true;
        }
    }
    private static void quota(File base, long additional, boolean creating) throws IOException {
        File[] files = base.listFiles();
        if (files == null) throw new IOException("cannot inspect private quota");
        long used = 0; int count = 0;
        for (File entry : files) {
            if (!entry.isFile()) continue;
            long length = entry.length();
            if (length > GLOBAL_LIMIT || used > GLOBAL_LIMIT - length) throw new IOException("private log quota exceeded");
            used += length; count++;
        }
        if ((creating && count >= 100) || used > GLOBAL_LIMIT - additional || base.getUsableSpace() < MIN_FREE + additional)
            throw new IOException("private log quota or free-space limit");
    }
    static List<String> sessions(Context context) {
        File[] files = directory(context).listFiles(); List<String> out = new ArrayList<>();
        if (files == null) return out;
        Arrays.sort(files, (a,b) -> Long.compare(b.lastModified(), a.lastModified()));
        for (File entry : files) {
            String name = entry.getName();
            if (entry.isFile() && name.matches("[a-f0-9-]{36}[.]tlse")) out.add(name.substring(0,36));
            if (out.size() == 100) break;
        }
        return out;
    }
    static long sessionModified(Context context,String id) throws IOException {
        if(id==null || !id.matches("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"))
            throw new IOException("invalid session id");
        File root=directory(context).getCanonicalFile(), requested=new File(root,id+".tlse");
        File target=requested.getCanonicalFile();
        if(!target.equals(requested) || !root.equals(target.getParentFile()) || !target.isFile())
            throw new IOException("invalid private session path");
        return target.lastModified();
    }
    /** A bounded snapshot: individual records are authenticated, not necessarily the whole log. */
    static final class Page {
        final String text;
        final boolean hasMore, active;
        Page(String text, boolean hasMore, boolean active) {
            this.text=text; this.hasMore=hasMore; this.active=active;
        }
    }
    static Page previewPage(Context context, String id, int page) throws Exception {
        if (id==null || !id.matches("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}") || page<0 || page>50000)
            throw new IOException("invalid session or page");
        final long snapshotSize;
        final boolean active;
        final FileInputStream stream;
        synchronized (QUOTA_LOCK) {
            File base=directory(context).getCanonicalFile(), requested=new File(base,id+".tlse");
            File source=requested.getCanonicalFile();
            if(!source.equals(requested) || !base.equals(source.getParentFile()) || !source.isFile())
                throw new IOException("invalid private session path");
            snapshotSize=source.length();
            if(snapshotSize<4 || snapshotSize>LIMIT)throw new IOException("invalid private session size");
            active=ACTIVE.contains(id);
            stream=new FileInputStream(source);
        }
        final long first=(long)page*4, last=first+4;
        long expected=0,totalPlain=0,physical=4;
        boolean hasMore=false, complete=false;
        StringBuilder text=new StringBuilder();
        try(DataInputStream in=new DataInputStream(new BufferedInputStream(stream))) {
            SecretKey secret=key(false);
            int version=in.readInt();
            if(version!=MAGIC && version!=LEGACY_MAGIC)throw new IOException("unsupported TLS record version");
            while(physical<snapshotSize) {
                if(Thread.currentThread().isInterrupted())throw new InterruptedIOException("preview cancelled");
                if(snapshotSize-physical<33)throw new IOException("incomplete TLS record header");
                int size=in.readInt(); long seq=in.readLong(),flowId=in.readLong(); int kind=in.readUnsignedByte();
                if(size<17 || size>8208 || physical+33L+size>snapshotSize || seq!=expected
                    || kind>(version==MAGIC?3:2) || (kind==2?flowId!=0:flowId<=0))
                    throw new IOException("invalid TLS record");
                byte[] iv=new byte[12],sealed=new byte[size];in.readFully(iv);in.readFully(sealed);
                physical+=33L+size;
                Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE,secret,new GCMParameterSpec(128,iv));
                cipher.updateAAD(aad(id,seq,flowId,kind,version));byte[] plain=cipher.doFinal(sealed);
                try {
                    if(kind==2) {
                        if(plain.length!=17)throw new IOException("invalid completion record");
                        DataInputStream footer=new DataInputStream(new ByteArrayInputStream(plain));
                        if(footer.readLong()!=expected || footer.readLong()!=totalPlain || physical!=snapshotSize)
                            throw new IOException("completion totals mismatch");
                        boolean dropped=footer.readBoolean(); complete=true;
                        text.append(dropped?"\n[记录已结束，但存在丢弃或截断]\n":"\n[记录已认证结束，不代表捕获了所有网络流量]\n");
                        break;
                    }
                    if(expected>=last) {hasMore=true;break;}
                    if(expected>=first) {
                        if(kind==3) {
                            TlsFlowEvent event=TlsFlowEvent.decode(plain);
                            if(event.flowId!=flowId)throw new IOException("flow evidence identity mismatch");
                            text.append("\n[连接信息]\n").append(event.display());
                        } else {
                            text.append("\n连接 #").append(flowId).append(kind==1?" → 客户端发送\n":" ← 服务器响应\n");
                            text.append(new String(plain,StandardCharsets.UTF_8));
                        }
                    }
                    totalPlain+=plain.length; expected++;
                } finally {Arrays.fill(plain,(byte)0);}
            }
        }
        if(active)text.append("\n[实时快照：记录仍在进行，结束状态尚未认证]\n");
        else if(!complete && !hasMore)text.append("\n[记录未正常结束或缺少认证结束信息]\n");
        else if(hasMore)text.append("\n[还有后续记录，当前页不验证整个会话]\n");
        return new Page(text.toString(),hasMore,active);
    }
    static String preview(Context context, String id) throws Exception {
        if (id == null || !id.matches("[a-f0-9-]{36}")) throw new IOException("invalid session");
        StringBuilder text = new StringBuilder("TLS application bytes · bounded preview, not parsed HTTP\n");
        SecretKey secret = key(false); int decoded = 0; long expected = 0, totalPlain = 0; boolean complete = false;
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(new FileInputStream(new File(directory(context), id + ".tlse"))))) {
            int version=in.readInt();
            if (version!=MAGIC && version!=LEGACY_MAGIC) throw new IOException("unsupported TLS record version");
            while (decoded < 32768) {
                int first = in.read();
                if (first < 0) { text.append("\n[中断：缺少认证结束记录，会话不完整]\n"); break; }
                int size = (first << 24) | (in.readUnsignedByte()<<16) | (in.readUnsignedByte()<<8) | in.readUnsignedByte();
                if (size < 17 || size > 8208) throw new IOException("invalid record length");
                long seq = in.readLong(), flowId = in.readLong(); int kind = in.readUnsignedByte();
                if (seq != expected || kind > (version==MAGIC?3:2) || (kind == 2 ? flowId != 0 : flowId <= 0)) throw new IOException("invalid record metadata");
                byte[] iv = new byte[12], sealed = new byte[size]; in.readFully(iv); in.readFully(sealed);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, secret, new GCMParameterSpec(128, iv));
                cipher.updateAAD(aad(id, seq, flowId, kind, version)); byte[] plain = cipher.doFinal(sealed);
                try {
                    if (kind == 2) {
                        if (plain.length != 17) throw new IOException("invalid completion record");
                        DataInputStream footer = new DataInputStream(new ByteArrayInputStream(plain));
                        if (footer.readLong() != expected || footer.readLong() != totalPlain) throw new IOException("completion totals mismatch");
                        boolean dropped = footer.readBoolean();
                        if (in.read() != -1) throw new IOException("data after completion");
                        text.append(dropped ? "\n[认证结束：记录存在丢弃/截断]\n" : "\n[认证结束：已保存记录完整；不证明全部网络流量被记录]\n");
                        complete = true; break;
                    }
                    int count = Math.min(plain.length, 32768 - decoded);
                    if (kind==3) {
                        TlsFlowEvent event=TlsFlowEvent.decode(plain);
                        if(event.flowId!=flowId)throw new IOException("flow evidence identity mismatch");
                        text.append("\n[连接证据，非正文]\n").append(event.display());
                    } else {
                        text.append("\n连接 #").append(flowId).append(kind == 1 ? " → 客户端发送\n" : " ← 服务器响应\n");
                        text.append(new String(plain, 0, count, StandardCharsets.UTF_8));
                    }
                    decoded += count; totalPlain += plain.length; expected++;
                } finally { Arrays.fill(plain, (byte)0); }
            }
            if (!complete && decoded >= 32768) text.append("\n[预览限于32KiB：未验证后续记录或认证结束，不能证明整个文件完整]\n");
        }
        return text.toString();
    }
    static final class Evidence {
        final List<TlsFlowEvent> events;
        final boolean authenticatedEnd, truncated;
        Evidence(List<TlsFlowEvent> events,boolean complete,boolean truncated) {
            this.events=Collections.unmodifiableList(new ArrayList<>(events));authenticatedEnd=complete;this.truncated=truncated;
        }
    }
    /** Explicit opt-in only. Authenticates bounded whole log; discards plaintext application bytes. */
    static Evidence evidence(Context context,String id) throws Exception {
        if(id==null || !id.matches("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"))throw new IOException("invalid session");
        File base=directory(context).getCanonicalFile(), requested=new File(base,id+".tlse");
        File source=requested.getCanonicalFile();
        if(!source.equals(requested) || !base.equals(source.getParentFile()) || source.length()>LIMIT)
            throw new IOException("invalid private evidence path/size");
        synchronized(QUOTA_LOCK) {if(ACTIVE.contains(id))throw new IOException("stop recording before correlation");}
        List<TlsFlowEvent> events=new ArrayList<>();long expected=0,total=0,physical=4;
        SecretKey secret=key(false);
        try(DataInputStream in=new DataInputStream(new BufferedInputStream(new FileInputStream(source)))) {
            int version=in.readInt();if(version!=MAGIC && version!=LEGACY_MAGIC)throw new IOException("unsupported TLS record version");
            for(int records=0;records<200000;records++) {
                if(Thread.currentThread().isInterrupted())throw new java.io.InterruptedIOException("evidence cancelled");
                int first=in.read();if(first<0)return new Evidence(events,false,true);
                int size=(first<<24)|(in.readUnsignedByte()<<16)|(in.readUnsignedByte()<<8)|in.readUnsignedByte();
                if(size<17 || size>8208 || physical+33L+size>LIMIT)throw new IOException("invalid evidence record size");
                physical+=33L+size;
                long seq=in.readLong(),flowId=in.readLong();int kind=in.readUnsignedByte();
                if(seq!=expected || kind>(version==MAGIC?3:2) || (kind==2?flowId!=0:flowId<=0))throw new IOException("invalid evidence record");
                byte[] iv=new byte[12],sealed=new byte[size];in.readFully(iv);in.readFully(sealed);
                Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,secret,new GCMParameterSpec(128,iv));
                cipher.updateAAD(aad(id,seq,flowId,kind,version));byte[] plain=cipher.doFinal(sealed);
                try {
                    if(kind==2) {
                        if(plain.length!=17)throw new IOException("invalid evidence footer");
                        DataInputStream footer=new DataInputStream(new ByteArrayInputStream(plain));
                        if(footer.readLong()!=expected || footer.readLong()!=total)throw new IOException("evidence totals mismatch");
                        boolean dropped=footer.readBoolean();if(in.read()!=-1)throw new IOException("data after evidence footer");
                        return new Evidence(events,true,dropped);
                    }
                    if(kind==3) {
                        if(events.size()>=4096)throw new IOException("flow evidence event limit");
                        TlsFlowEvent event=TlsFlowEvent.decode(plain);
                        if(event.flowId!=flowId)throw new IOException("flow evidence identity mismatch");events.add(event);
                    }
                    total+=plain.length;expected++;
                } finally {Arrays.fill(plain,(byte)0);}
            }
            throw new IOException("evidence record count limit");
        }
    }
    private static byte[] aad(String id, long seq, long flowId, int kind, int version) {
        String label=version==LEGACY_MAGIC?"NetCap TLS record v2|":"NetCap TLS record v3|";
        return (label + id + "|" + seq + "|" + flowId + "|" + kind).getBytes(StandardCharsets.US_ASCII);
    }
    private static File directory(Context context) { return new File(context.getNoBackupFilesDir(), "tls-sessions"); }
    private static synchronized SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        if (store.containsAlias(ALIAS)) return (SecretKey)store.getKey(ALIAS, null);
        if (!create) throw new IOException("TLS record key unavailable");
        KeyGenerator generator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build());
        return generator.generateKey();
    }
}
