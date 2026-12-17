package com.liu0615j.homelink;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.IBinder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileWriter;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * 前台看护服务：拉起并看守 Go 子进程（伪装成 libhomelink.so 的可执行文件）。
 *
 * 常驻低重要性通知相当于桌面版的托盘图标：通知在 = 服务在。
 * 子进程一旦退出（面板点退出、被杀、崩溃），本服务立即自停并撤通知、拆 VPN，
 * 绝不留「通知说在运行、其实已经退出」的假状态。
 */
public class PanelService extends Service {

    static final String PANEL_URL = "http://127.0.0.1:8766";
    static final String CHANNEL_ID = "homelink_panel";
    private static final int NOTIFICATION_ID = 8766;
    private static final long KEEPER_INTERVAL_MS = 3000;
    private static final int DEAD_AFTER_MISSES = 4;       // 活过之后连续探活失败次数
    private static final long COLD_START_GRACE_MS = 45000; // 冷启动等面板起来的宽限

    private Thread keeperThread;
    private volatile boolean keeperRunning;
    private Process goProcess;
    private ConnectivityManager.NetworkCallback lanIpCallback;

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel(this);
        // 先把局域网 IP 写好再拉 Go 子进程，面板一打开就能显示共享地址。
        updateLanIpFile();
        registerLanIpCallback();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Notification notification = buildNotification();
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIFICATION_ID, notification);
            }
        } catch (Exception e) {
            // 前台服务启动被系统拒绝时如实自停，绝不闪退拖垮整个应用。
            appendLog("startForeground failed: " + e);
            stopSelf();
            return START_NOT_STICKY;
        }
        ensureKeeper();
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null; // 不提供绑定，通信走本机 HTTP 与 Unix socket
    }

    @Override
    public void onDestroy() {
        keeperRunning = false;
        unregisterLanIpCallback();
        if (keeperThread != null) keeperThread.interrupt();
        stopVpnService();
        destroyGoProcess();
        stopForeground(true);
        super.onDestroy();
    }

    static void createChannel(Context context) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null || nm.getNotificationChannel(CHANNEL_ID) != null) return;
        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "家链面板服务", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("家链在后台运行时显示的常驻通知");
        channel.setShowBadge(false);
        nm.createNotificationChannel(channel);
    }

    private Notification buildNotification() {
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pending = PendingIntent.getActivity(
                this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle("家链")
                .setContentText("面板服务运行中，点按打开")
                .setContentIntent(pending)
                .setOngoing(true)
                .build();
    }

    private synchronized void ensureKeeper() {
        if (keeperThread != null && keeperThread.isAlive()) return;
        keeperRunning = true;
        keeperThread = new Thread(new Runnable() {
            @Override public void run() { keeperLoop(); }
        }, "homelink-keeper");
        keeperThread.setDaemon(true);
        keeperThread.start();
    }

    private void keeperLoop() {
        long startedAt = System.currentTimeMillis();
        boolean everAlive = panelReachable();
        if (everAlive) {
            // 端口已经应答：是幸存的旧 Go 进程，只监视、不重复拉起。
            appendLog("panel already answering, watching existing process");
        } else {
            startGoProcess();
        }
        int misses = 0;
        while (keeperRunning) {
            try {
                Thread.sleep(KEEPER_INTERVAL_MS);
            } catch (InterruptedException e) {
                return;
            }
            if (!keeperRunning) return;

            // 自己拉起的子进程退出了：立刻自停，不等探活计数。
            if (goProcess != null && !isAlive(goProcess)) {
                appendLog("go process exited, stopping service");
                shutdown();
                return;
            }
            if (panelReachable()) {
                everAlive = true;
                misses = 0;
                continue;
            }
            if (!everAlive) {
                if (System.currentTimeMillis() - startedAt > COLD_START_GRACE_MS) {
                    appendLog("panel never came up within grace period, stopping");
                    shutdown();
                    return;
                }
            } else if (++misses >= DEAD_AFTER_MISSES) {
                appendLog("panel unreachable " + misses + " times, stopping");
                shutdown();
                return;
            }
        }
    }

    private void shutdown() {
        keeperRunning = false;
        stopVpnService();
        destroyGoProcess();
        stopForeground(true);
        stopSelf();
    }

    private void stopVpnService() {
        try {
            Intent stop = new Intent(this, LinkVpnService.class);
            stop.setAction(LinkVpnService.ACTION_STOP);
            startService(stop);
        } catch (Exception ignored) {
        }
        try {
            stopService(new Intent(this, LinkVpnService.class));
        } catch (Exception ignored) {
        }
    }

    private void destroyGoProcess() {
        Process p = goProcess;
        goProcess = null;
        if (p != null) {
            try { p.destroy(); } catch (Exception ignored) { }
        }
    }

    private static boolean isAlive(Process p) {
        try {
            p.exitValue();
            return false;
        } catch (IllegalThreadStateException e) {
            return true;
        }
    }

    static boolean panelReachable() {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(PANEL_URL + "/").openConnection();
            conn.setConnectTimeout(800);
            conn.setReadTimeout(1500);
            conn.setRequestMethod("GET");
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void startGoProcess() {
        updateLanIpFile();
        try {
            File nativeDir = new File(getApplicationInfo().nativeLibraryDir);
            File binary = new File(nativeDir, "libhomelink.so");
            ProcessBuilder builder = new ProcessBuilder(binary.getAbsolutePath());
            builder.directory(getFilesDir());
            builder.redirectErrorStream(true);
            // 环境变量是 Java 壳与 Go 进程之间的一次性注入通道。
            builder.environment().put("HL_DATA_DIR", getFilesDir().getAbsolutePath());
            builder.environment().put("HL_NO_BROWSER", "1");
            builder.environment().put("HL_LISTEN", "127.0.0.1:8766");
            try {
                String tz = TimeZone.getDefault().getID();
                if (tz != null && !tz.isEmpty()) builder.environment().put("TZ", tz);
            } catch (Exception ignored) {
            }
            String dns = systemDnsServers();
            if (dns != null && !dns.isEmpty()) builder.environment().put("HL_DNS", dns);

            goProcess = builder.start();
            appendLog("go process started: " + binary.getAbsolutePath());
            // 必须持续排空子进程输出，否则管道写满会把子进程堵死。
            final Process process = goProcess;
            Thread drain = new Thread(new Runnable() {
                @Override public void run() { drainOutput(process); }
            }, "homelink-go-output");
            drain.setDaemon(true);
            drain.start();
        } catch (Exception e) {
            appendLog("failed to start go process: " + e);
        }
    }

    private void drainOutput(Process process) {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new InputStreamReader(process.getInputStream(), "UTF-8"));
            String line;
            while ((line = reader.readLine()) != null) {
                appendRawLog(line);
            }
        } catch (Exception ignored) {
        } finally {
            if (reader != null) {
                try { reader.close(); } catch (Exception ignored) { }
            }
        }
    }

    /**
     * 局域网 IP 兜底：新版安卓限制普通进程用 netlink 枚举网卡，
     * Go 子进程 net.Interfaces() 拿不到 wlan0 地址，代理共享地址
     * 就显示不出来。Java 壳用 ConnectivityManager 取 Wi-Fi/以太网
     * 的私有 IPv4 写进 filesDir/lan-ip.txt（即 HL_DATA_DIR 下），
     * Go 侧读文件兜底。IP 只用于本机面板显示，不进日志、不外传。
     */
    private void registerLanIpCallback() {
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return;
            lanIpCallback = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) { updateLanIpFile(); }
                @Override public void onLost(Network network) { updateLanIpFile(); }
                @Override public void onLinkPropertiesChanged(
                        Network network, LinkProperties props) { updateLanIpFile(); }
                @Override public void onCapabilitiesChanged(
                        Network network, NetworkCapabilities caps) { updateLanIpFile(); }
            };
            NetworkRequest request = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                    .build();
            cm.registerNetworkCallback(request, lanIpCallback);
        } catch (Exception ignored) {
            lanIpCallback = null;
        }
    }

    private void unregisterLanIpCallback() {
        if (lanIpCallback == null) return;
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) cm.unregisterNetworkCallback(lanIpCallback);
        } catch (Exception ignored) {
        }
        lanIpCallback = null;
    }

    private synchronized void updateLanIpFile() {
        File file = new File(getFilesDir(), "lan-ip.txt");
        String ip = currentLanIPv4();
        try {
            if (ip == null) {
                // 拿不到就删文件，Go 侧回到「没找到局域网地址」提示，
                // 不能留着旧 IP 误导用户填错地址。
                if (file.exists()) file.delete();
                return;
            }
            File tmp = new File(getFilesDir(), "lan-ip.txt.tmp");
            FileWriter writer = new FileWriter(tmp, false);
            try {
                writer.write(ip);
                writer.write('\n');
            } finally {
                writer.close();
            }
            if (!tmp.renameTo(file)) {
                // 个别文件系统 rename 覆盖失败时退回直写。
                FileWriter direct = new FileWriter(file, false);
                try {
                    direct.write(ip);
                    direct.write('\n');
                } finally {
                    direct.close();
                }
                tmp.delete();
            }
        } catch (Exception ignored) {
        }
    }

    /** 当前 Wi-Fi（优先）/以太网的私有 IPv4；排除 VPN 与回环，拿不到返回 null。 */
    private String currentLanIPv4() {
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return null;
            String best = null;
            int bestScore = 0;
            for (Network network : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps == null
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue;
                }
                int score;
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    score = 2;
                } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                    score = 1;
                } else {
                    continue;
                }
                if (score <= bestScore) continue;
                LinkProperties props = cm.getLinkProperties(network);
                if (props == null) continue;
                for (LinkAddress link : props.getLinkAddresses()) {
                    InetAddress addr = link.getAddress();
                    if (addr instanceof Inet4Address && isPrivateIPv4(addr)) {
                        best = addr.getHostAddress();
                        bestScore = score;
                        break;
                    }
                }
            }
            return best;
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean isPrivateIPv4(InetAddress addr) {
        if (addr.isLoopbackAddress() || addr.isLinkLocalAddress()) return false;
        byte[] b = addr.getAddress();
        if (b.length != 4) return false;
        int a = b[0] & 0xff;
        int c = b[1] & 0xff;
        return a == 10
                || (a == 172 && c >= 16 && c <= 31)
                || (a == 192 && c == 168);
    }

    /** 读当前活动网络的系统 DNS，逗号分隔；读不到返回 null，Go 侧用公共 DNS 兜底。 */
    private String systemDnsServers() {
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return null;
            Network network = cm.getActiveNetwork();
            if (network == null) return null;
            LinkProperties props = cm.getLinkProperties(network);
            if (props == null) return null;
            StringBuilder sb = new StringBuilder();
            for (InetAddress addr : props.getDnsServers()) {
                String host = addr.getHostAddress();
                if (host == null || host.isEmpty()) continue;
                if (sb.length() > 0) sb.append(',');
                sb.append(host);
            }
            return sb.length() > 0 ? sb.toString() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private File logFile() {
        return new File(getFilesDir(), "applog.txt");
    }

    private void appendLog(String message) {
        String stamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
        appendRawLog(stamp + " [PanelService] " + message);
    }

    private synchronized void appendRawLog(String line) {
        FileWriter writer = null;
        try {
            writer = new FileWriter(logFile(), true);
            writer.write(line);
            writer.write('\n');
        } catch (Exception ignored) {
        } finally {
            if (writer != null) {
                try { writer.close(); } catch (Exception ignored) { }
            }
        }
    }
}
