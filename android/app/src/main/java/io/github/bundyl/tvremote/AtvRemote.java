package io.github.bundyl.tvremote;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONObject;

import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Date;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;

/**
 * Android TV Remote Service v2 (Google TV, Android TV, Chromecast with Google TV, Sony, TCL, Hisense, Philips...).
 * Pairing on port 6467 with a 6-character code shown on the TV, then commands on port 6466.
 */
final class AtvRemote {
    interface Events { void emit(String event, String data); }

    private static final String ALIAS = "tvremote-atv";
    private static final int PAIR_PORT = 6467, REMOTE_PORT = 6466;

    private final Events events;
    private SSLSocket pairSock;
    private volatile SSLSocket remoteSock;
    private volatile boolean active;
    private volatile int gen;

    AtvRemote(Events events) { this.events = events; }

    // ---------- TLS with our own client certificate ----------

    private static KeyStore keystore() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(ALIAS)) {
            KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
            long now = System.currentTimeMillis();
            g.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setKeySize(2048)
                    .setCertificateSubject(new X500Principal("CN=atvremote"))
                    .setCertificateSerialNumber(BigInteger.valueOf(now))
                    .setCertificateNotBefore(new Date(now - 86400000L))
                    .setCertificateNotAfter(new Date(now + 30L * 365 * 86400000L))
                    .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA1, KeyProperties.DIGEST_SHA256,
                            KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512)
                    .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1, KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                    .build());
            g.generateKeyPair();
        }
        return ks;
    }

    private static SSLContext context() throws Exception {
        final KeyStore ks = keystore();
        final X509Certificate cert = (X509Certificate) ks.getCertificate(ALIAS);
        final PrivateKey key = (PrivateKey) ks.getKey(ALIAS, null);
        X509ExtendedKeyManager km = new X509ExtendedKeyManager() {
            @Override public String[] getClientAliases(String t, Principal[] i) { return new String[]{ALIAS}; }
            @Override public String chooseClientAlias(String[] t, Principal[] i, Socket s) { return ALIAS; }
            @Override public String chooseEngineClientAlias(String[] t, Principal[] i, SSLEngine e) { return ALIAS; }
            @Override public String[] getServerAliases(String t, Principal[] i) { return null; }
            @Override public String chooseServerAlias(String t, Principal[] i, Socket s) { return null; }
            @Override public X509Certificate[] getCertificateChain(String a) { return new X509Certificate[]{cert}; }
            @Override public PrivateKey getPrivateKey(String a) { return key; }
        };
        X509TrustManager trustAll = new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
            @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(new javax.net.ssl.KeyManager[]{km}, new TrustManager[]{trustAll}, new SecureRandom());
        return ctx;
    }

    private static SSLSocket open(String host, int port) throws Exception {
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(host, port), 4000);
        SSLSocket s = (SSLSocket) context().getSocketFactory().createSocket(raw, host, port, true);
        s.setUseClientMode(true);
        s.setSoTimeout(0);
        s.startHandshake();
        return s;
    }

    // ---------- Pairing ----------

    private static Proto.W pairing() { return new Proto.W().v(1, 2).v(2, 200); }

    private static Proto.R expect(InputStream in, int field) throws Exception {
        Proto.R r = Proto.parse(Proto.readFramed(in));
        long status = r.num(2, 0);
        if (status != 200) throw new Exception("tv said " + status);
        if (!r.has(field)) throw new Exception("unexpected reply");
        return r;
    }

    synchronized void pair(String host, String clientName) {
        closePair();
        try {
            pairSock = open(host, PAIR_PORT);
            OutputStream out = pairSock.getOutputStream();
            InputStream in = pairSock.getInputStream();
            Proto.W enc = new Proto.W().v(1, 3).v(2, 6); // hexadecimal, 6 symbols

            Proto.writeFramed(out, pairing().m(10, new Proto.W().s(1, "atvremote").s(2, clientName)).bytes());
            expect(in, 11);
            Proto.writeFramed(out, pairing().m(20, new Proto.W().m(1, enc).v(3, 1)).bytes());
            expect(in, 20);
            Proto.writeFramed(out, pairing().m(30, new Proto.W().m(1, enc).v(2, 1)).bytes());
            expect(in, 31);
            events.emit("code", null);
        } catch (Exception e) {
            closePair();
            events.emit("error", "pairing: " + e.getMessage());
        }
    }

    private static byte[] unsigned(BigInteger n) {
        byte[] b = n.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            byte[] t = new byte[b.length - 1];
            System.arraycopy(b, 1, t, 0, t.length);
            return t;
        }
        return b;
    }

    synchronized void code(String code) {
        try {
            if (pairSock == null) throw new Exception("pairing not started");
            code = code.trim().toUpperCase();
            if (!code.matches("[0-9A-F]{6}")) throw new Exception("the code is 6 letters/numbers (0-9, A-F)");
            Certificate[] peer = pairSock.getSession().getPeerCertificates();
            RSAPublicKey server = (RSAPublicKey) peer[0].getPublicKey();
            RSAPublicKey client = (RSAPublicKey) keystore().getCertificate(ALIAS).getPublicKey();

            MessageDigest h = MessageDigest.getInstance("SHA-256");
            h.update(unsigned(client.getModulus()));
            h.update(unsigned(client.getPublicExponent()));
            h.update(unsigned(server.getModulus()));
            h.update(unsigned(server.getPublicExponent()));
            byte[] tail = new byte[2];
            tail[0] = (byte) Integer.parseInt(code.substring(2, 4), 16);
            tail[1] = (byte) Integer.parseInt(code.substring(4, 6), 16);
            h.update(tail);
            byte[] secret = h.digest();
            if ((secret[0] & 0xFF) != Integer.parseInt(code.substring(0, 2), 16)) {
                events.emit("badcode", null);
                return;
            }
            Proto.writeFramed(pairSock.getOutputStream(), pairing().m(40, new Proto.W().b(1, secret)).bytes());
            expect(pairSock.getInputStream(), 41);
            closePair();
            events.emit("paired", null);
        } catch (Exception e) {
            closePair();
            events.emit("error", "code: " + e.getMessage());
        }
    }

    private void closePair() {
        if (pairSock != null) { try { pairSock.close(); } catch (Exception ignored) {} pairSock = null; }
    }

    // ---------- Remote ----------

    void connect(final String host) {
        close();
        active = true;
        final int g = ++gen;
        new Thread(() -> {
            SSLSocket s = null;
            boolean ready = false;
            try {
                s = open(host, REMOTE_PORT);
                remoteSock = s;
                InputStream in = s.getInputStream();
                while (active && remoteSock == s) {
                    Proto.R m = Proto.parse(Proto.readFramed(in));
                    if (m.has(1)) {
                        Proto.W info = new Proto.W().s(1, "TV Remote").s(2, "bundyl").v(3, 1).s(4, "1")
                                .s(5, "io.github.bundyl.tvremote").s(6, "1.0.0");
                        send(new Proto.W().m(1, new Proto.W().v(1, 622).m(2, info)));
                    } else if (m.has(2)) {
                        send(new Proto.W().m(2, new Proto.W().v(1, 622)));
                        if (!ready && g == gen) { ready = true; events.emit("ready", null); }
                    } else if (m.has(8)) {
                        Proto.R ping = m.msg(8);
                        send(new Proto.W().m(9, new Proto.W().v(1, ping == null ? 0 : ping.num(1, 0))));
                    } else if (m.has(40)) {
                        Proto.R st = m.msg(40);
                        if (g == gen) events.emit("power", st != null && st.num(1, 0) != 0 ? "on" : "off");
                    } else if (m.has(50)) {
                        Proto.R v = m.msg(50);
                        if (v != null) {
                            JSONObject o = new JSONObject();
                            o.put("max", v.num(6, 0));
                            o.put("level", v.num(7, 0));
                            o.put("muted", v.num(8, 0) != 0);
                            if (g == gen) events.emit("volume", o.toString());
                        }
                    }
                }
            } catch (Exception e) {
                String msg = String.valueOf(e.getMessage());
                boolean auth = e instanceof javax.net.ssl.SSLException && !ready;
                if (g == gen) events.emit("closed", (auth ? "auth:" : "") + msg);
            } finally {
                if (s != null) try { s.close(); } catch (Exception ignored) {}
                if (remoteSock == s) remoteSock = null;
            }
        }, "atv-remote").start();
    }

    private void send(Proto.W msg) throws Exception {
        SSLSocket s = remoteSock;
        if (s == null) throw new Exception("not connected");
        synchronized (this) {
            Proto.writeFramed(s.getOutputStream(), msg.bytes());
        }
    }

    void key(int code, int direction) {
        try { send(new Proto.W().m(10, new Proto.W().v(1, code).v(2, direction))); }
        catch (Exception e) { events.emit("closed", "send: " + e.getMessage()); }
    }

    void link(String url) {
        try { send(new Proto.W().m(90, new Proto.W().s(1, url))); }
        catch (Exception e) { events.emit("closed", "send: " + e.getMessage()); }
    }

    void close() {
        active = false;
        gen++;
        SSLSocket s = remoteSock;
        remoteSock = null;
        if (s != null) try { s.close(); } catch (Exception ignored) {}
    }
}
