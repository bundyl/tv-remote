package io.github.bundyl.tvremote;

import android.content.Context;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/** Finds TVs on the local network: SSDP + mDNS for names, a port sweep of each local /24 for brands. */
final class Discovery {
    private static final int[] PORTS = {8060, 8001, 8002, 3001, 3000, 6466, 7345, 9000, 8009};

    private final Context ctx;
    private final OkHttpClient http;

    Discovery(Context ctx, OkHttpClient http) {
        this.ctx = ctx.getApplicationContext();
        this.http = http.newBuilder().connectTimeout(1500, TimeUnit.MILLISECONDS).readTimeout(2, TimeUnit.SECONDS).build();
    }

    static List<Inet4Address> localAddresses() {
        List<Inet4Address> out = new ArrayList<>();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (a instanceof Inet4Address && a.isSiteLocalAddress()) out.add((Inet4Address) a);
                }
            }
        } catch (Exception ignored) {}
        return out;
    }

    private String get(String url) {
        try (Response r = http.newCall(new Request.Builder().url(url).build()).execute()) {
            if (!r.isSuccessful() || r.body() == null) return null;
            return r.body().string();
        } catch (Exception e) { return null; }
    }

    private static String tag(String xml, String name) {
        if (xml == null) return null;
        Matcher m = Pattern.compile("<" + name + ">(.*?)</" + name + ">", Pattern.DOTALL).matcher(xml);
        return m.find() ? m.group(1).trim() : null;
    }

    JSONArray run() {
        final Map<String, Set<Integer>> open = new ConcurrentHashMap<>();
        final Map<String, String> names = new ConcurrentHashMap<>();   // ip -> friendly name
        final Map<String, String> hints = new ConcurrentHashMap<>();   // ip -> brand hint from SSDP/mDNS
        final Set<String> extra = ConcurrentHashMap.newKeySet();       // responders outside our /24
        List<Inet4Address> locals = localAddresses();

        WifiManager wifi = (WifiManager) ctx.getSystemService(Context.WIFI_SERVICE);
        WifiManager.MulticastLock lock = null;
        try { if (wifi != null) { lock = wifi.createMulticastLock("tvremote"); lock.setReferenceCounted(false); lock.acquire(); } }
        catch (Exception ignored) {}

        ExecutorService work = Executors.newFixedThreadPool(128);
        final long deadline = System.currentTimeMillis() + 3500;

        // SSDP
        for (final Inet4Address local : locals) {
            work.submit(() -> {
                try (DatagramSocket sock = new DatagramSocket(new InetSocketAddress(local, 0))) {
                    sock.setSoTimeout(400);
                    InetAddress group = InetAddress.getByName("239.255.255.250");
                    String[] targets = {"ssdp:all", "roku:ecp", "urn:lge-com:service:webos-second-screen:1",
                            "urn:samsung.com:device:RemoteControlReceiver:1", "urn:dial-multiscreen-org:service:dial:1"};
                    for (int round = 0; round < 2; round++) {
                        for (String st : targets) {
                            byte[] b = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: "
                                    + st + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
                            sock.send(new DatagramPacket(b, b.length, group, 1900));
                        }
                    }
                    byte[] buf = new byte[2048];
                    while (System.currentTimeMillis() < deadline) {
                        DatagramPacket p = new DatagramPacket(buf, buf.length);
                        try { sock.receive(p); } catch (java.net.SocketTimeoutException t) { continue; }
                        String msg = new String(p.getData(), 0, p.getLength(), StandardCharsets.UTF_8).toLowerCase();
                        String ip = p.getAddress().getHostAddress();
                        extra.add(ip);
                        if (msg.contains("roku")) hints.put(ip, "roku");
                        else if (msg.contains("webos") || msg.contains("lge")) hints.putIfAbsent(ip, "lg");
                        else if (msg.contains("samsung")) hints.putIfAbsent(ip, "samsung");
                    }
                } catch (Exception ignored) {}
            });
        }

        // mDNS names for Google TV / Android TV and Fire TV
        final List<NsdServiceInfo> services = Collections.synchronizedList(new ArrayList<>());
        final NsdManager nsd = (NsdManager) ctx.getSystemService(Context.NSD_SERVICE);
        final List<NsdManager.DiscoveryListener> listeners = new ArrayList<>();
        if (nsd != null) {
            for (String type : new String[]{"_androidtvremote2._tcp.", "_amzn-wplay._tcp."}) {
                NsdManager.DiscoveryListener l = new NsdManager.DiscoveryListener() {
                    @Override public void onStartDiscoveryFailed(String t, int c) {}
                    @Override public void onStopDiscoveryFailed(String t, int c) {}
                    @Override public void onDiscoveryStarted(String t) {}
                    @Override public void onDiscoveryStopped(String t) {}
                    @Override public void onServiceFound(NsdServiceInfo s) { services.add(s); }
                    @Override public void onServiceLost(NsdServiceInfo s) {}
                };
                try { nsd.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, l); listeners.add(l); } catch (Exception ignored) {}
            }
        }

        // Port sweep of every local /24
        for (Inet4Address local : locals) {
            byte[] me = local.getAddress();
            for (int h = 1; h < 255; h++) {
                if ((me[3] & 0xFF) == h) continue;
                final String ip = (me[0] & 0xFF) + "." + (me[1] & 0xFF) + "." + (me[2] & 0xFF) + "." + h;
                for (final int port : PORTS) work.submit(() -> probe(ip, port, open));
            }
        }

        try { Thread.sleep(Math.max(0, deadline - System.currentTimeMillis())); } catch (InterruptedException ignored) {}

        // Probe SSDP responders outside our /24 too
        for (final String ip : extra) {
            if (open.containsKey(ip)) continue;
            for (final int port : PORTS) work.submit(() -> probe(ip, port, open));
        }

        if (nsd != null) {
            for (NsdManager.DiscoveryListener l : listeners) try { nsd.stopServiceDiscovery(l); } catch (Exception ignored) {}
            List<NsdServiceInfo> copy;
            synchronized (services) { copy = new ArrayList<>(services); }
            for (NsdServiceInfo s : copy) {
                final CountDownLatch done = new CountDownLatch(1);
                final String type = s.getServiceType();
                try {
                    nsd.resolveService(s, new NsdManager.ResolveListener() {
                        @Override public void onResolveFailed(NsdServiceInfo i, int c) { done.countDown(); }
                        @Override public void onServiceResolved(NsdServiceInfo i) {
                            if (i.getHost() != null) {
                                String ip = i.getHost().getHostAddress();
                                names.put(ip, i.getServiceName());
                                hints.put(ip, type != null && type.contains("amzn") ? "firetv" : "androidtv");
                                extra.add(ip);
                            }
                            done.countDown();
                        }
                    });
                    done.await(1500, TimeUnit.MILLISECONDS);
                } catch (Exception ignored) {}
            }
        }

        work.shutdown();
        try { work.awaitTermination(8, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
        work.shutdownNow();
        if (lock != null) try { lock.release(); } catch (Exception ignored) {}

        // Identify each host
        Set<String> hosts = ConcurrentHashMap.newKeySet();
        hosts.addAll(open.keySet());
        for (String ip : hints.keySet()) hosts.add(ip);
        final List<JSONObject> out = Collections.synchronizedList(new ArrayList<>());
        ExecutorService id = Executors.newFixedThreadPool(16);
        for (final String ip : hosts) {
            id.submit(() -> {
                JSONObject o = identify(ip, open.containsKey(ip) ? open.get(ip) : Collections.emptySet(), hints.get(ip), names.get(ip));
                if (o != null) out.add(o);
            });
        }
        id.shutdown();
        try { id.awaitTermination(8, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
        id.shutdownNow();

        JSONArray arr = new JSONArray();
        synchronized (out) { for (JSONObject o : out) arr.put(o); }
        return arr;
    }

    private static void probe(String ip, int port, Map<String, Set<Integer>> open) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(ip, port), 300);
            Set<Integer> set = open.get(ip);
            if (set == null) { set = ConcurrentHashMap.newKeySet(); Set<Integer> prev = open.putIfAbsent(ip, set); if (prev != null) set = prev; }
            set.add(port);
        } catch (Exception ignored) {}
    }

    private JSONObject device(String ip, String brand, String name, String mac, int port) {
        try {
            JSONObject o = new JSONObject();
            o.put("ip", ip);
            o.put("brand", brand);
            o.put("name", name);
            if (mac != null) o.put("mac", mac);
            if (port > 0) o.put("port", port);
            return o;
        } catch (Exception e) { return null; }
    }

    private JSONObject identify(String ip, Set<Integer> ports, String hint, String mdnsName) {
        // Fire TV: its remote service lives behind DIAL on 8009
        if ("firetv".equals(hint) || ports.contains(8009)) {
            if ("firetv".equals(hint) || get("http://" + ip + ":8009/apps/FireTVRemote") != null) {
                return device(ip, "firetv", mdnsName != null ? mdnsName : "Fire TV", null, 0);
            }
        }
        if ("roku".equals(hint) || ports.contains(8060)) {
            String info = get("http://" + ip + ":8060/query/device-info");
            if (info != null) {
                String name = tag(info, "user-device-name");
                if (name == null || name.isEmpty()) name = tag(info, "friendly-device-name");
                if (name == null || name.isEmpty()) name = tag(info, "model-name");
                String mac = tag(info, "wifi-mac");
                if (mac == null || mac.isEmpty()) mac = tag(info, "ethernet-mac");
                return device(ip, "roku", name != null ? name : "Roku", mac, 0);
            }
        }
        if ("samsung".equals(hint) || ports.contains(8001) || ports.contains(8002)) {
            String info = get("http://" + ip + ":8001/api/v2/");
            if (info != null && info.contains("device")) {
                try {
                    JSONObject j = new JSONObject(info);
                    JSONObject d = j.optJSONObject("device");
                    String name = j.optString("name", d != null ? d.optString("name", "Samsung TV") : "Samsung TV");
                    String mac = d != null ? d.optString("wifiMac", null) : null;
                    return device(ip, "samsung", name.replace("[TV] ", ""), mac, 0);
                } catch (Exception ignored) {}
                return device(ip, "samsung", "Samsung TV", null, 0);
            }
        }
        if ("lg".equals(hint) || ports.contains(3001) || ports.contains(3000)) {
            return device(ip, "lg", "LG TV", null, 0);
        }
        if (ports.contains(7345) || ports.contains(9000)) {
            for (int port : new int[]{7345, 9000}) {
                if (!ports.contains(port)) continue;
                String r = getAny("https://" + ip + ":" + port + "/state/device/power_mode");
                if (r != null && r.contains("STATUS")) return device(ip, "vizio", "Vizio TV", null, port);
            }
        }
        if ("androidtv".equals(hint) || ports.contains(6466)) {
            return device(ip, "androidtv", mdnsName != null ? mdnsName : "Google TV", null, 0);
        }
        return null;
    }

    /** Like get(), but returns the body for any status (Vizio answers 403 before pairing). */
    private String getAny(String url) {
        try (Response r = http.newCall(new Request.Builder().url(url).build()).execute()) {
            return r.body() == null ? "" : r.body().string();
        } catch (Exception e) { return null; }
    }
}
