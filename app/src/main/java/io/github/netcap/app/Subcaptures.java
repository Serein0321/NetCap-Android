package io.github.netcap.app;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.*;
import org.json.*;

/** One open interval per main capture. Materialization reads the finalized main index. */
final class Subcaptures {
    static final String FOLDER = "子抓包";
    private final List<Range> ranges = new ArrayList<>();
    private boolean recording, closed;

    static long nowMicros() {
        Instant now = Instant.now();
        return now.getEpochSecond() * 1_000_000 + now.getNano() / 1000;
    }
    synchronized boolean recording() {
        return recording;
    }
    synchronized void toggle(long now) {
        if (closed)
            return;
        if (recording)
            end(now);
        else {
            long start = ranges.isEmpty() ? now : Math.max(now, ranges.get(ranges.size() - 1).end);
            ranges.add(new Range(start));
            recording = true;
        }
    }
    private void end(long now) {
        if (recording) {
            Range range = ranges.get(ranges.size() - 1);
            range.end = Math.max(range.start, now);
            recording = false;
        }
    }
    synchronized void close(long now) {
        end(now);
        closed = true;
    }
    synchronized JSONArray intervals() throws JSONException {
        JSONArray out = new JSONArray();
        for (Range r : ranges)
            out.put(r.metadata());
        return out;
    }

    void save(File main, JSONObject metadata) throws IOException, JSONException {
        if (ranges.isEmpty())
            return;
        Path parent = main.toPath();
        Path staging = Files.createTempDirectory(parent, ".subcaptures-");
        try {
            for (int i = 0; i < ranges.size(); i++) {
                Range r = ranges.get(i);
                r.dir = Files.createDirectory(staging.resolve(
                    String.format(Locale.ROOT, "子抓包_%03d", i + 1))).toFile();
                try (OutputStream out = new FileOutputStream(PacketStore.segment(r.dir, 1))) {
                    out.write(PCAP_HEADER);
                }
                Files.createFile(new File(r.dir, "packets.idx").toPath());
            }
            copyPackets(main);
            for (Range r : ranges) {
                JSONObject manifest = r.metadata()
                    .put("scope", "subcapture")
                    .put("parentCaptureScope", metadata.optString("scope"))
                    .put("label", metadata.optString("label"))
                    .put("uid", metadata.optInt("uid", -1))
                    .put("uids", metadata.optJSONArray("uids"))
                    .put("processes", metadata.optJSONArray("processes"))
                    .put("protocol", metadata.optInt("protocol"))
                    .put("interface", metadata.optInt("interface"))
                    .put("state", metadata.optString("state"))
                    .put("captureDurationMillis", (r.end - r.start) / 1000)
                    .put("started", r.start / 1000)
                    .put("finished", r.end / 1000)
                    .put("written", r.count)
                    .put("bytes", r.bytes)
                    .put("up", r.up)
                    .put("down", r.count - r.up)
                    .put("formatVersion", 2);
                PacketStore.saveManifest(r.dir, manifest);
            }
            Files.move(staging, parent.resolve(FOLDER), StandardCopyOption.ATOMIC_MOVE);
        } finally {
            if (Files.isDirectory(staging))
                try {
                    // Only remove paths created in this staging directory by this save.
                    for (Range r : ranges) {
                        if (r.dir == null)
                            continue;
                        for (String name : new String[] {
                                 "capture_0001.pcap", "packets.idx", "session.json", "session.json.tmp"})
                            Files.deleteIfExists(new File(r.dir, name).toPath());
                        Files.deleteIfExists(r.dir.toPath());
                    }
                    Files.deleteIfExists(staging);
                } catch (IOException ignored) {
                }
        }
    }

    private void copyPackets(File main) throws IOException {
        try (RandomAccessFile idx = new RandomAccessFile(new File(main, "packets.idx"), "r");
            PacketStore.RawReader raw = new PacketStore.RawReader(main);
            Output output = new Output()) {
            long count = idx.length() / PacketStore.ROW;
            for (long i = 0; i < count; i++) {
                PacketStore.Record record = PacketStore.row(idx, main, i);
                Range r = find(record.seconds * 1_000_000 + record.micros);
                if (r != null)
                    output.append(r, record, raw.read(record));
            }
        }
    }

    private Range find(long timestamp) {
        int low = 0, high = ranges.size();
        while (low < high) {
            int mid = low + (high - low) / 2;
            if (ranges.get(mid).end <= timestamp)
                low = mid + 1;
            else
                high = mid;
        }
        if (low == ranges.size() || timestamp < ranges.get(low).start)
            return null;
        return ranges.get(low);
    }

    private static final byte[] PCAP_HEADER = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        .putInt(0xa1b2c3d4).putShort((short) 2).putShort((short) 4)
        .putInt(0).putInt(0).putInt(262144).putInt(101).array();

    private static final class Range {
        final long start;
        long end, count, bytes, up, offset = 24;
        File dir;
        Range(long start) {
            this.start = start;
        }
        JSONObject metadata() throws JSONException {
            return new JSONObject().put("startEpochMicros", start).put("endEpochMicros", end);
        }
    }

    // Delayed UID attribution can make adjacent rows belong to different intervals.
    private static final class Output implements Closeable {
        private Range current;
        private OutputStream pcap, index;
        private final ByteBuffer header = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        void append(Range r, PacketStore.Record record, byte[] raw) throws IOException {
            if (r != current) {
                close();
                pcap = new BufferedOutputStream(
                    new FileOutputStream(PacketStore.segment(r.dir, 1), true));
                index = new BufferedOutputStream(
                    new FileOutputStream(new File(r.dir, "packets.idx"), true));
                current = r;
            }
            header.clear();
            header.putInt((int) record.seconds).putInt(record.micros)
                .putInt(record.caplen).putInt(record.wirelen);
            pcap.write(header.array());
            pcap.write(raw);
            record.id = ++r.count;
            record.segment = 1;
            record.offset = r.offset + 16;
            PacketStore.writeRow(index, record);
            r.offset += 16 + raw.length;
            r.bytes += raw.length;
            if (record.dir == 1)
                r.up++;
        }
        @Override
        public void close() throws IOException {
            try (OutputStream savedIndex = index; OutputStream savedPcap = pcap) {
                index = null;
                pcap = null;
                current = null;
            }
        }
    }
}
