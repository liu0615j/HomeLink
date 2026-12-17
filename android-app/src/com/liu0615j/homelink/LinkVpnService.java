package com.liu0615j.homelink;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * 全机接管的 VPN 服务：建 TUN，把 fd 经 Unix socket（SCM_RIGHTS）交给 Go 进程。
 *
 * 时序上先由 Go 侧连通 MASQUE 隧道、再请求本服务建 TUN，避免「TUN 已接管
 * 但隧道没通」的流量黑洞。自家包名被排除在 VPN 之外，Go 子进程与 Java
 * 同 UID，出站走物理网络，天然防环路。
 */
public class LinkVpnService extends VpnService {

    static final String ACTION_STOP = "com.liu0615j.homelink.STOP_VPN";
    static volatile boolean running;

    private static final int NOTIFICATION_ID = 8767;
    private static final int TUN_MTU = 1280;
    private static final String FALLBACK_TUN_IP = "172.16.0.2";

    /** 国内消息 / 支付 / 电商 App 直连绕过 VPN，避免境外出口被风控。 */
    private static final String[] DIRECT_PACKAGES = {
            "com.tencent.mm",               // 微信
            "com.tencent.mobileqq",         // QQ
            "com.alibaba.android.rimet",    // 钉钉
            "com.ss.android.lark",          // 飞书
            "com.eg.android.AlipayGphone",  // 支付宝
            "com.taobao.taobao",            // 淘宝
    };

    private ParcelFileDescriptor tun;
    private Thread pollerThread;
    private volatile boolean pollerRunning;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            teardown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (tun != null) return START_STICKY; // 已有 TUN，防重复建

        String warpV4 = stripPrefix(extractJsonString(fetchStatus(), "warpV4"));
        if (warpV4 == null || warpV4.isEmpty()) warpV4 = FALLBACK_TUN_IP;

        Builder builder = new Builder();
        builder.setSession("家链");
        builder.setMtu(TUN_MTU);
        builder.setBlocking(true);
        // 必须用账户分配的地址，服务端按分配地址收包，假地址会被丢弃。
        builder.addAddress(warpV4, 32);
        // 只走 IPv4 默认路由；不加 IPv6 地址/路由，避免 v6 出口黑洞卡住浏览器。
        builder.addRoute("0.0.0.0", 0);
        builder.addDnsServer("1.1.1.1");
        builder.addDnsServer("1.0.0.1");
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException ignored) {
        }
        for (String pkg : DIRECT_PACKAGES) {
            try {
                builder.addDisallowedApplication(pkg);
            } catch (PackageManager.NameNotFoundException ignored) {
                // 没装就跳过
            }
        }

        ParcelFileDescriptor established;
        try {
            established = builder.establish();
        } catch (Exception e) {
            established = null;
        }
        if (established == null) {
            sendByteToGo((byte) 'D');
            stopSelf();
            return START_NOT_STICKY;
        }
        tun = established;
        running = true;
        startForegroundCompat();

        if (!sendFdToGo(tun)) {
            // fd 没送出去就立刻拆 TUN，防止流量进了没人处理的黑洞。
            teardown();
            stopSelf();
            return START_NOT_STICKY;
        }
        startPoller();
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        // 用户在系统设置里关 VPN，或被别的 VPN 顶替。
        teardown();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        pollerRunning = false;
        if (pollerThread != null) pollerThread.interrupt();
        teardown();
        super.onDestroy();
    }

    private void startForegroundCompat() {
        PanelService.createChannel(this);
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pending = PendingIntent.getActivity(
                this, 1, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, PanelService.CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notification = builder
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle("家链")
                .setContentText("全机接管已开启，流量经隧道出口")
                .setContentIntent(pending)
                .setOngoing(true)
                .build();
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIFICATION_ID, notification);
            }
        } catch (Exception ignored) {
            // 通知/前台化失败不拆已建好的隧道，更不能闪退。
        }
    }

    /** 拆除冗余路径之一：状态里 vpnWant 变 false 或面板连续拉不到，立即拆 TUN 自停。 */
    private void startPoller() {
        pollerRunning = true;
        pollerThread = new Thread(new Runnable() {
            @Override public void run() {
                int misses = 0;
                while (pollerRunning) {
                    try {
                        Thread.sleep(1000);
                    } catch (InterruptedException e) {
                        return;
                    }
                    if (!pollerRunning) return;
                    String status = fetchStatus();
                    if (status == null) {
                        if (++misses >= 3) {
                            teardown();
                            stopSelf();
                            return;
                        }
                        continue;
                    }
                    misses = 0;
                    if (!status.contains("\"vpnWant\":true")) {
                        teardown();
                        stopSelf();
                        return;
                    }
                }
            }
        }, "homelink-vpn-poller");
        pollerThread.setDaemon(true);
        pollerThread.start();
    }

    private synchronized void teardown() {
        running = false;
        pollerRunning = false;
        if (tun != null) {
            try { tun.close(); } catch (Exception ignored) { }
            tun = null;
        }
        try { stopForeground(true); } catch (Exception ignored) { }
        NotificationManager nm =
                (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) nm.cancel(NOTIFICATION_ID);
    }

    private File fdSocketFile() {
        return new File(new File(getFilesDir(), "link"), "vpn-fd.sock");
    }

    /** 以 SCM_RIGHTS 把 TUN fd 发给 Go：1 字节 'F' + 附带 fd。 */
    private boolean sendFdToGo(ParcelFileDescriptor fd) {
        LocalSocket socket = new LocalSocket();
        try {
            socket.connect(new LocalSocketAddress(
                    fdSocketFile().getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            socket.setFileDescriptorsForSend(new java.io.FileDescriptor[]{fd.getFileDescriptor()});
            OutputStream out = socket.getOutputStream();
            out.write('F');
            out.flush();
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            try { socket.close(); } catch (Exception ignored) { }
        }
    }

    /** 发单字节信号（如 'D' 表示拒绝/失败），不带 fd。 */
    private void sendByteToGo(byte value) {
        LocalSocket socket = new LocalSocket();
        try {
            socket.connect(new LocalSocketAddress(
                    fdSocketFile().getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            OutputStream out = socket.getOutputStream();
            out.write(value);
            out.flush();
        } catch (Exception ignored) {
        } finally {
            try { socket.close(); } catch (Exception ignored) { }
        }
    }

    /** 拉状态 JSON 原文（最多读 64KB）；失败返回 null。 */
    private String fetchStatus() {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(
                    PanelService.PANEL_URL + "/api/guardian/status").openConnection();
            conn.setConnectTimeout(800);
            conn.setReadTimeout(1500);
            if (conn.getResponseCode() != 200) return null;
            InputStream in = conn.getInputStream();
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int n;
            while ((n = in.read(chunk)) > 0 && buffer.size() < 65536) {
                buffer.write(chunk, 0, Math.min(n, 65536 - buffer.size()));
            }
            in.close();
            return new String(buffer.toByteArray(), "UTF-8");
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /** 粗取 JSON 字符串字段，不引入 JSON 库。 */
    static String extractJsonString(String json, String field) {
        if (json == null) return null;
        String needle = "\"" + field + "\":\"";
        int start = json.indexOf(needle);
        if (start < 0) return null;
        start += needle.length();
        int end = json.indexOf('"', start);
        if (end < 0) return null;
        return json.substring(start, end);
    }

    /** 去掉地址可能带的前缀长度，如 172.16.0.2/32 → 172.16.0.2。 */
    static String stripPrefix(String addr) {
        if (addr == null) return null;
        int slash = addr.indexOf('/');
        return slash >= 0 ? addr.substring(0, slash) : addr;
    }
}
