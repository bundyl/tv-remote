package io.github.bundyl.tvremote;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Just enough protobuf to speak the Android TV remote protocol without a code generator. */
final class Proto {
    private Proto() {}

    static final class W {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        W v(int field, long value) { varint(out, ((long) field << 3)); varint(out, value); return this; }
        W b(int field, byte[] value) { varint(out, ((long) field << 3) | 2); varint(out, value.length); out.write(value, 0, value.length); return this; }
        W s(int field, String value) { return b(field, value.getBytes(StandardCharsets.UTF_8)); }
        W m(int field, W sub) { return b(field, sub.bytes()); }
        byte[] bytes() { return out.toByteArray(); }
    }

    /** Parsed message: field number -> values (Long for varints, byte[] for length-delimited). */
    static final class R {
        final Map<Integer, List<Object>> f = new HashMap<>();

        boolean has(int field) { return f.containsKey(field); }
        long num(int field, long dflt) {
            List<Object> l = f.get(field);
            if (l == null) return dflt;
            for (Object o : l) if (o instanceof Long) return (Long) o;
            return dflt;
        }
        byte[] raw(int field) {
            List<Object> l = f.get(field);
            if (l == null) return null;
            for (Object o : l) if (o instanceof byte[]) return (byte[]) o;
            return null;
        }
        R msg(int field) { byte[] b = raw(field); return b == null ? null : parse(b); }
    }

    static void varint(ByteArrayOutputStream o, long v) {
        while ((v & ~0x7FL) != 0) { o.write((int) ((v & 0x7F) | 0x80)); v >>>= 7; }
        o.write((int) v);
    }

    static R parse(byte[] b) {
        R r = new R();
        int[] pos = {0};
        while (pos[0] < b.length) {
            long key = readVarint(b, pos);
            int field = (int) (key >>> 3), type = (int) (key & 7);
            Object val;
            if (type == 0) val = readVarint(b, pos);
            else if (type == 2) {
                int len = (int) readVarint(b, pos);
                if (len < 0 || pos[0] + len > b.length) break;
                byte[] sub = new byte[len];
                System.arraycopy(b, pos[0], sub, 0, len);
                pos[0] += len;
                val = sub;
            } else if (type == 5) { pos[0] += 4; continue; }
            else if (type == 1) { pos[0] += 8; continue; }
            else break;
            List<Object> l = r.f.get(field);
            if (l == null) { l = new ArrayList<>(); r.f.put(field, l); }
            l.add(val);
        }
        return r;
    }

    private static long readVarint(byte[] b, int[] pos) {
        long result = 0;
        int shift = 0;
        while (pos[0] < b.length && shift < 64) {
            int c = b[pos[0]++] & 0xFF;
            result |= (long) (c & 0x7F) << shift;
            if ((c & 0x80) == 0) break;
            shift += 7;
        }
        return result;
    }

    /** Messages on the wire are prefixed with their length as a varint. */
    static void writeFramed(OutputStream os, byte[] msg) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        varint(o, msg.length);
        o.write(msg, 0, msg.length);
        os.write(o.toByteArray());
        os.flush();
    }

    static byte[] readFramed(InputStream in) throws IOException {
        long len = 0;
        int shift = 0;
        while (true) {
            int c = in.read();
            if (c < 0) throw new EOFException("closed");
            len |= (long) (c & 0x7F) << shift;
            if ((c & 0x80) == 0) break;
            shift += 7;
            if (shift > 28) throw new IOException("bad length");
        }
        if (len > 1 << 20) throw new IOException("message too large");
        byte[] buf = new byte[(int) len];
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new EOFException("closed");
            off += n;
        }
        return buf;
    }
}
