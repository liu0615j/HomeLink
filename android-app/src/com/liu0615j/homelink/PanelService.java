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
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.os.IBinder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileWriter;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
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

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Notification notification = buildNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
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
