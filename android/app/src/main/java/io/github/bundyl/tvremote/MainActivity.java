package io.github.bundyl.tvremote;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;

import org.json.JSONObject;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import okhttp3.ConnectionSpec;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;

public class MainActivity extends Activity {
    private WebView web;
    private OkHttpClient http;
    private AtvRemote atv;
    private final Map<String, WebSocket> sockets = new ConcurrentHashMap<>();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService pool = Executors.newCachedThreadPool();
    private final ExecutorService atvQueue = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(0xFF0E0F12);
        getWindow().setNavigationBarColor(0xFF0E0F12);

        http = buildClient();
        atv = new AtvRemote((event, data) -> callJs("__atv", JSONObject.quote(event) + "," + (data == null ? "null" : JSONObject.quote(data))));

        web = new WebView(this);
        web.setBackgroundColor(0xFF0E0F12);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(true);
        web.setWebChromeClient(new WebChromeClient());
        web.addJavascriptInterface(new Bridge(), "Native");
        setContentView(web);
        web.loadUrl("file:///android_asset/index.html");
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (web != null) web.evaluateJavascript("window.__resume&&window.__resume()", null);
    }

    @Override
    public void onBackPressed() { moveTaskToBack(true); }

    @Override
    protected void onDestroy() {
        for (WebSocket ws : sockets.values()) ws.cancel();
        sockets.clear();
        atv.close();
        pool.shutdownNow();
        atvQueue.shutdownNow();
        super.onDestroy();
    }

    /** TVs use their own self-signed certificates on the local network, so accept them. */
    private static OkHttpClient buildClient() {
        try {
            X509TrustManager trustAll = new X509TrustManager() {
                @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            };
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[]{trustAll}, new SecureRandom());
            return new OkHttpClient.Builder()
                    .sslSocketFactory(ctx.getSocketFactory(), trustAll)
                    .hostnameVerifier((host, session) -> true)
                    .connectionSpecs(Arrays.asList(ConnectionSpec.MODERN_TLS, ConnectionSpec.COMPATIBLE_TLS, ConnectionSpec.CLEARTEXT))
                    .connectTimeout(4, TimeUnit.SECONDS)
                    .readTimeout(0, TimeUnit.SECONDS)
                    .pingInterval(20, TimeUnit.SECONDS)
                    .build();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private void callJs(String fn, String args) {
        final String js = "window." + fn + "&&window." + fn + "(" + args + ")";
        main.post(() -> { if (web != null) web.evaluateJavascript(js, null); });
    }

    private void emit(String id, String event, String data) {
        callJs("__ns", JSONObject.quote(id) + "," + JSONObject.quote(event) + "," + (data == null ? "null" : JSONObject.quote(data)));
    }

    private void wake(String mac) {
        String hex = mac.replaceAll("[^0-9A-Fa-f]", "");
        if (hex.length() != 12) return;
        byte[] m = new byte[6];
        for (int i = 0; i < 6; i++) m[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        byte[] pkt = new byte[6 + 16 * 6];
        for (int i = 0; i < 6; i++) pkt[i] = (byte) 0xFF;
        for (int i = 6; i < pkt.length; i += 6) System.arraycopy(m, 0, pkt, i, 6);
        List<String> targets = new ArrayList<>();
        targets.add("255.255.255.255");
        for (Inet4Address a : Discovery.localAddresses()) {
            byte[] b = a.getAddress();
            targets.add((b[0] & 0xFF) + "." + (b[1] & 0xFF) + "." + (b[2] & 0xFF) + ".255");
        }
        for (int round = 0; round < 3; round++) {
            for (String t : targets) {
                for (int port : new int[]{9, 7}) {
                    try (DatagramSocket s = new DatagramSocket()) {
                        s.setBroadcast(true);
                        s.send(new DatagramPacket(pkt, pkt.length, InetAddress.getByName(t), port));
                    } catch (Exception ignored) {}
                }
            }
            try { Thread.sleep(150); } catch (InterruptedException ignored) {}
        }
    }

    private class Bridge {
        // ---- WebSockets (LG, Samsung) ----
        @JavascriptInterface
        public void open(final String id, final String url) {
            Request req;
            try { req = new Request.Builder().url(url).build(); }
            catch (Exception e) { emit(id, "close", "bad url"); return; }
            WebSocket ws = http.newWebSocket(req, new WebSocketListener() {
                @Override public void onOpen(WebSocket w, Response r) { emit(id, "open", null); }
                @Override public void onMessage(WebSocket w, String text) { emit(id, "message", text); }
                @Override public void onClosing(WebSocket w, int code, String reason) { w.close(1000, null); }
                @Override public void onClosed(WebSocket w, int code, String reason) { sockets.remove(id); emit(id, "close", reason); }
                @Override public void onFailure(WebSocket w, Throwable t, Response r) {
                    sockets.remove(id);
                    emit(id, "close", t == null ? "failed" : String.valueOf(t.getMessage()));
                }
            });
            sockets.put(id, ws);
        }

        @JavascriptInterface
        public void send(String id, String text) {
            WebSocket ws = sockets.get(id);
            if (ws != null) ws.send(text);
        }

        @JavascriptInterface
        public void close(String id) {
            WebSocket ws = sockets.remove(id);
            if (ws != null && !ws.close(1000, null)) ws.cancel();
        }

        // ---- HTTP (Roku, Fire TV, Vizio) ----
        @JavascriptInterface
        public void http(final String id, final String method, final String url, final String headersJson,
                         final String body, final int timeoutMs) {
            pool.submit(() -> {
                int status = 0;
                String text = "";
                try {
                    Request.Builder b = new Request.Builder().url(url);
                    String type = "application/json";
                    if (headersJson != null && !headersJson.isEmpty()) {
                        JSONObject h = new JSONObject(headersJson);
                        for (Iterator<String> it = h.keys(); it.hasNext(); ) {
                            String k = it.next();
                            if (k.equalsIgnoreCase("content-type")) type = h.getString(k);
                            b.header(k, h.getString(k));
                        }
                    }
                    String m = method == null ? "GET" : method.toUpperCase();
                    RequestBody rb = null;
                    if (!m.equals("GET") && !m.equals("HEAD")) {
                        rb = RequestBody.create(body == null ? "" : body, MediaType.parse(type));
                    }
                    b.method(m, rb);
                    OkHttpClient c = http.newBuilder()
                            .callTimeout(Math.max(1000, timeoutMs), TimeUnit.MILLISECONDS)
                            .readTimeout(Math.max(1000, timeoutMs), TimeUnit.MILLISECONDS)
                            .build();
                    try (Response r = c.newCall(b.build()).execute()) {
                        status = r.code();
                        text = r.body() == null ? "" : r.body().string();
                    }
                } catch (Exception e) {
                    status = 0;
                    text = String.valueOf(e.getMessage());
                }
                callJs("__http", JSONObject.quote(id) + "," + status + "," + JSONObject.quote(text));
            });
        }

        // ---- Android TV / Google TV ----
        @JavascriptInterface public void atvPair(final String host, final String name) { atvQueue.submit(() -> atv.pair(host, name)); }
        @JavascriptInterface public void atvCode(final String code) { atvQueue.submit(() -> atv.code(code)); }
        @JavascriptInterface public void atvConnect(final String host) { atv.connect(host); }
        @JavascriptInterface public void atvKey(final int code, final int direction) { atvQueue.submit(() -> atv.key(code, direction)); }
        @JavascriptInterface public void atvLink(final String url) { atvQueue.submit(() -> atv.link(url)); }
        @JavascriptInterface public void atvClose() { atv.close(); }

        // ---- Discovery & wake ----
        @JavascriptInterface
        public void discover() {
            pool.submit(() -> callJs("__found", new Discovery(MainActivity.this, http).run().toString()));
        }

        @JavascriptInterface
        public void wol(final String mac) { pool.submit(() -> wake(mac)); }
    }
}
