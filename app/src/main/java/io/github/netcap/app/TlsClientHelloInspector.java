package io.github.netcap.app;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Bounded, side-effect-free classification of a peeked TLS ClientHello.
 * Input bytes must be peeked, not consumed: unsupported traffic needs its exact original bytes
 * for a future transparent bypass. This class does not authenticate the peer or enable routing.
 */
final class TlsClientHelloInspector {
    static final int MAX_INPUT = 65536;
    enum Decision { NEED_MORE, BYPASS, CANDIDATE }
    static final class Result {
        final Decision decision;
        final String host;
        private Result(Decision decision, String host) { this.decision = decision; this.host = host; }
    }
    private static final Result MORE = new Result(Decision.NEED_MORE, "");
    private static final Result BYPASS = new Result(Decision.BYPASS, "");
    static Result bypass() { return BYPASS; }
    private static int u16(byte[] b, int p) { return ((b[p] & 255) << 8) | (b[p + 1] & 255); }
    private static int u24(byte[] b, int p) { return (u16(b, p) << 8) | (b[p + 2] & 255); }

    static Result inspect(byte[] input) {
        if (input == null || input.length > MAX_INPUT) return BYPASS;
        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        int p = 0, required = -1;
        while (p < input.length) {
            if (input.length - p < 5) return MORE;
            int type = input[p] & 255;
            int versionMajor = input[p + 1] & 255;
            int recordLength = u16(input, p + 3);
            if (type != 22 || versionMajor != 3 || recordLength == 0 || recordLength > 18432) return BYPASS;
            if (input.length - p - 5 < recordLength) return MORE;
            if (hello.size() + recordLength > MAX_INPUT) return BYPASS;
            hello.write(input, p + 5, recordLength);
            p += 5 + recordLength;
            byte[] bytes = hello.toByteArray();
            if (bytes.length >= 4 && required < 0) {
                if ((bytes[0] & 255) != 1) return BYPASS;
                required = 4 + u24(bytes, 1);
                if (required > MAX_INPUT || required < 42) return BYPASS;
            }
            if (required >= 0 && bytes.length >= required) return parse(bytes, required);
        }
        return input.length == MAX_INPUT ? BYPASS : MORE;
    }

    private static Result parse(byte[] b, int end) {
        try {
            int p = 4;
            if (p + 34 > end || (b[p] & 255) != 3) return BYPASS;
            p += 34; // legacy version and random
            if (p >= end) return BYPASS;
            int session = b[p++] & 255;
            if (session > 32 || p + session + 2 > end) return BYPASS;
            p += session;
            int ciphers = u16(b, p); p += 2;
            if (ciphers < 2 || (ciphers & 1) != 0 || p + ciphers + 1 > end) return BYPASS;
            p += ciphers;
            int compression = b[p++] & 255;
            if (compression == 0 || p + compression + 2 > end) return BYPASS;
            p += compression;
            int extensions = u16(b, p); p += 2;
            if (p + extensions != end) return BYPASS;
            String host = null; boolean sawSni = false, sawAlpn = false, h1 = false;
            while (p < end) {
                if (p + 4 > end) return BYPASS;
                int type = u16(b, p), length = u16(b, p + 2); p += 4;
                if (p + length > end) return BYPASS;
                int e = p + length;
                if (type == 0xfe0d || type == 0xffce) return BYPASS; // ECH identities are not the target.
                if (type == 0) {
                    if (sawSni || length < 5 || u16(b, p) != length - 2) return BYPASS;
                    sawSni = true; int q = p + 2;
                    while (q < e) {
                        if (q + 3 > e) return BYPASS;
                        int nameType = b[q++] & 255, n = u16(b, q); q += 2;
                        if (n == 0 || q + n > e) return BYPASS;
                        if (nameType == 0) {
                            if (host != null || n > 253) return BYPASS;
                            for (int i = q; i < q + n; i++) if ((b[i] & 255) > 127) return BYPASS;
                            host = new String(b, q, n, StandardCharsets.US_ASCII).toLowerCase(Locale.ROOT);
                            if (!validDns(host)) return BYPASS;
                        }
                        q += n;
                    }
                } else if (type == 16) {
                    if (sawAlpn || length < 3 || u16(b, p) != length - 2) return BYPASS;
                    sawAlpn = true; int q = p + 2;
                    while (q < e) {
                        int n = b[q++] & 255;
                        if (n == 0 || q + n > e) return BYPASS;
                        if (n == 8 && "http/1.1".equals(new String(b, q, n, StandardCharsets.US_ASCII))) h1 = true;
                        q += n;
                    }
                }
                p = e;
            }
            if (host == null || sawAlpn && !h1) return BYPASS;
            return new Result(Decision.CANDIDATE, host);
        } catch (IndexOutOfBoundsException malformed) {
            return BYPASS;
        }
    }
    private static boolean validDns(String value) {
        if (value.length() > 253 || value.indexOf('.') < 1 || value.matches("[0-9.]+")) return false;
        for (String label : value.split("\\.", -1))
            if (label.length() > 63 || !label.matches("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")) return false;
        return true;
    }
}
