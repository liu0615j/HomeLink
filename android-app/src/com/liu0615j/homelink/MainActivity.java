package com.liu0615j.homelink;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.DownloadListener;
import android.webkit.JavascriptInterface;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;

/**
 * 启动 Activity：WebView 面板壳 + VPN 授权发起方。
 *
 * 面板页面与 API 全部由 Go 子进程在本机 8766 端口提供；本类负责拉起
 * PanelService、等面板就绪后加载 WebView、把 JS 的 alert/confirm/prompt
 * 映射成原生对话框、拦截下载落盘、轮询状态里的 vpnWant 发起 VPN 授权，
 * 并通过 AndroidBridge 给面板提供退出 / 分享 BUG 报告 / 复制三个能力。
 */
public class MainActivity extends Activity {

    private static final int READY_POLL_LIMIT = 40;      // 40 × 500ms ≈ 20 秒
    private static final int REQ_NOTIFICATIONS = 1001;
    private static final int REQ_VPN = 2001;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private FrameLayout root;
    private WebView webView;
    private volatile boolean vpnPollerRunning;
    private volatile boolean vpnPromptShowing;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        root = new FrameLayout(this);
        root.setBackgroundColor(Color.WHITE);
        // v19：内容铺满窗口（不进状态栏/导航栏底下），上下系统栏白底黑字，
        // 不再出现大黑边。清单 targetSdk 34 是铺满长屏的前提。
        try {
        getWindow().addFlags(android.view.WindowManager.LayoutParams
                .FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        getWindow().clearFlags(android.view.WindowManager.LayoutParams
                .FLAG_TRANSLUCENT_STATUS
                | android.view.WindowManager.LayoutParams.FLAG_TRANSLUCENT_NAVIGATION);
        getWindow().setStatusBarColor(Color.WHITE);
        getWindow().setNavigationBarColor(Color.WHITE);
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(true);
            android.view.WindowInsetsController c =
                    getWindow().getInsetsController();
            if (c != null) {
                c.setSystemBarsAppearance(
                        android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
                        android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
            }
        }
        if (Build.VERSION.SDK_INT >= 23) {
            int flags = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (Build.VERSION.SDK_INT >= 26) flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            getWindow().getDecorView().setSystemUiVisibility(flags);
        }
        } catch (Exception ignored) {
            // 系统栏外观设置失败不影响使用，绝不因它闪退。
        }
        setContentView(root);
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
            try {
                requestPermissions(
                        new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIFICATIONS);
            } catch (Exception ignored) { }
        }
        handleOAuthIntent(getIntent());
        startFlow();
        startVpnPoller();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleOAuthIntent(intent);
    }

    /**
     * 谷歌登录回跳：只把 code/state 交给本机 Go 引擎换 token，
     * Java 壳不保存、不记录授权码。面板服务可能还没起来，后台重试几次。
     */
    private void handleOAuthIntent(Intent intent) {
        if (intent == null || intent.getData() == null) return;
        Uri data = intent.getData();
        if (!"com.googleusercontent.apps.386396342342-l8j9ofa3l6oss9spvhom9p6glrj3l6si".equals(data.getScheme())
                || !"/oauth2redirect".equals(data.getPath())) {
            return;
        }
        final String code = data.getQueryParameter("code");
        final String state = data.getQueryParameter("state");
        final String error = data.getQueryParameter("error");
        // 清掉 Intent 里的授权码，避免 Activity 重建时重复提交。
        intent.setData(null);
        new Thread(new Runnable() {
            @Override public void run() {
                String body = "{\"code\":" + jsonString(code)
                        + ",\"state\":" + jsonString(state)
                        + ",\"error\":" + jsonString(error) + "}";
                for (int i = 0; i < 40; i++) {
                    if (postPanelJson("/api/guardian/auth/callback", body)) {
                        ui.post(new Runnable() {
                            @Override public void run() {
                                Toast.makeText(MainActivity.this,
                                        "谷歌登录已返回家链，正在确认账号状态",
                                        Toast.LENGTH_LONG).show();
                                if (webView != null) webView.reload();
                            }
                        });
                        return;
                    }
                    try { Thread.sleep(500); } catch (InterruptedException e) { return; }
                }
                ui.post(new Runnable() {
                    @Override public void run() {
                        Toast.makeText(MainActivity.this,
                                "谷歌登录回跳没送到家链，请重新点登录",
                                Toast.LENGTH_LONG).show();
                    }
                });
            }
        }, "homelink-oauth-callback").start();
    }

    private boolean postPanelJson(String path, String body) {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(PanelService.PANEL_URL + path).openConnection();
            conn.setConnectTimeout(1000);
            conn.setReadTimeout(30000);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setDoOutput(true);
            OutputStream out = conn.getOutputStream();
            out.write(body.getBytes("UTF-8"));
            out.close();
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String jsonString(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
            }
        }
        return out.append('"').toString();
    }

    @Override
    protected void onDestroy() {
        vpnPollerRunning = false;
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    /* ---------------- 拉起服务并等面板就绪 ---------------- */

    private void startFlow() {
        showLoading();
        Intent service = new Intent(this, PanelService.class);
        try {
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(service);
            else startService(service);
        } catch (Exception e) {
            try { startService(service); } catch (Exception ignored) { }
        }
        pollUntilReady();
    }

    private void pollUntilReady() {
        new Thread(new Runnable() {
            @Override public void run() {
                for (int i = 0; i < READY_POLL_LIMIT; i++) {
                    if (panelReachable()) {
                        ui.post(new Runnable() {
                            @Override public void run() { showWeb(); }
                        });
                        return;
                    }
                    try { Thread.sleep(500); } catch (InterruptedException e) { return; }
                }
                ui.post(new Runnable() {
                    @Override public void run() { showError(); }
                });
            }
        }, "homelink-ready-poll").start();
    }

    private boolean panelReachable() {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(PanelService.PANEL_URL + "/").openConnection();
            conn.setConnectTimeout(800);
            conn.setReadTimeout(1500);
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private LinearLayout centeredColumn() {
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setGravity(Gravity.CENTER);
        column.setBackgroundColor(Color.WHITE);
        int pad = (int) (28 * getResources().getDisplayMetrics().density);
        column.setPadding(pad, pad, pad, pad);
        return column;
    }

    private void showLoading() {
        LinearLayout column = centeredColumn();
        ProgressBar spinner = new ProgressBar(this);
        TextView text = new TextView(this);
        text.setText("家链正在启动，稍等几秒…");
        text.setTextColor(Color.BLACK);
        text.setGravity(Gravity.CENTER);
        column.addView(spinner);
        column.addView(text);
        root.removeAllViews();
        root.addView(column, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void showError() {
        LinearLayout column = centeredColumn();
        TextView text = new TextView(this);
        text.setText("面板服务没起来。可能是后台进程被系统杀了，点重试再拉一次；还不行就把应用从最近任务里划掉重开。");
        text.setTextColor(Color.BLACK);
        text.setGravity(Gravity.CENTER);
        Button retry = new Button(this);
        retry.setText("重试");
        retry.setOnClickListener(new android.view.View.OnClickListener() {
            @Override public void onClick(android.view.View v) { startFlow(); }
        });
        column.addView(text);
        column.addView(retry);
        root.removeAllViews();
        root.addView(column, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    /* ---------------- WebView 面板 ---------------- */

    private void showWeb() {
        if (webView != null) return;
        webView = new WebView(this);
        webView.setBackgroundColor(Color.WHITE);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(true);
        String ua = settings.getUserAgentString();
        settings.setUserAgentString((ua == null ? "" : ua) + " HomeLink-Android");

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUrl(request.getUrl().toString());
            }

            @Override
            @SuppressWarnings("deprecation")
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleUrl(url);
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request,
                                        WebResourceError error) {
                if (request.isForMainFrame()) showError();
            }
        });
        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition,
                                        String mimeType, long contentLength) {
                handleUrl(url);
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onJsAlert(WebView view, String url, String message, final JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setPositiveButton("好", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { result.confirm(); }
                        })
                        .setOnCancelListener(new DialogInterface.OnCancelListener() {
                            @Override public void onCancel(DialogInterface d) { result.cancel(); }
                        })
                        .show();
                return true;
            }

            @Override
            public boolean onJsConfirm(WebView view, String url, String message, final JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setPositiveButton("确定", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { result.confirm(); }
                        })
                        .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { result.cancel(); }
                        })
                        .setOnCancelListener(new DialogInterface.OnCancelListener() {
                            @Override public void onCancel(DialogInterface d) { result.cancel(); }
                        })
                        .show();
                return true;
            }

            @Override
            public boolean onJsPrompt(WebView view, String url, String message,
                                      String defaultValue, final JsPromptResult result) {
                final android.widget.EditText input = new android.widget.EditText(MainActivity.this);
                input.setText(defaultValue == null ? "" : defaultValue);
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setView(input)
                        .setPositiveButton("确定", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) {
                                result.confirm(input.getText().toString());
                            }
                        })
                        .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { result.cancel(); }
                        })
                        .setOnCancelListener(new DialogInterface.OnCancelListener() {
                            @Override public void onCancel(DialogInterface d) { result.cancel(); }
                        })
                        .show();
                return true;
            }
        });
        webView.addJavascriptInterface(new Bridge(), "AndroidBridge");
        root.removeAllViews();
        root.addView(webView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        webView.loadUrl(PanelService.PANEL_URL + "/");
    }

    /**
     * 导航分流：面板内的配置/打包下载拦截落盘；面板内其他地址放行；
     * 外部 http/https 交系统浏览器；其他 scheme 吞掉。
     * 返回 true 表示已处理、WebView 不要自己导航。
     */
    private boolean handleUrl(String url) {
        if (url == null) return true;
        if (url.startsWith(PanelService.PANEL_URL)) {
            String path = url.substring(PanelService.PANEL_URL.length());
            if (path.startsWith("/api/ovpn") || path.startsWith("/api/zip")) {
                downloadToDownloads(url);
                return true;
            }
            return false;
        }
        if (url.startsWith("http://") || url.startsWith("https://")) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            } catch (Exception ignored) {
            }
            return true;
        }
        return true;
    }

    private void downloadToDownloads(final String url) {
        new Thread(new Runnable() {
            @Override public void run() {
                HttpURLConnection conn = null;
                try {
                    conn = (HttpURLConnection) new URL(url).openConnection();
                    conn.setConnectTimeout(5000);
                    conn.setReadTimeout(30000);
                    if (conn.getResponseCode() != 200) throw new Exception("HTTP " + conn.getResponseCode());
                    String name = guessFileName(conn.getHeaderField("Content-Disposition"), url);
                    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                    InputStream in = conn.getInputStream();
                    byte[] chunk = new byte[8192];
                    int n;
                    while ((n = in.read(chunk)) > 0) buffer.write(chunk, 0, n);
                    in.close();
                    final String where = saveToDownloads(name, buffer.toByteArray());
                    ui.post(new Runnable() {
                        @Override public void run() {
                            Toast.makeText(MainActivity.this,
                                    "已保存到 " + where, Toast.LENGTH_LONG).show();
                        }
                    });
                } catch (final Exception e) {
                    ui.post(new Runnable() {
                        @Override public void run() {
                            Toast.makeText(MainActivity.this,
                                    "下载失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
                        }
                    });
                } finally {
                    if (conn != null) conn.disconnect();
                }
            }
        }, "homelink-download").start();
    }

    private String guessFileName(String contentDisposition, String url) {
        if (contentDisposition != null) {
            int idx = contentDisposition.indexOf("filename=");
            if (idx >= 0) {
                String name = contentDisposition.substring(idx + "filename=".length())
                        .trim().replace("\"", "");
                int semi = name.indexOf(';');
                if (semi >= 0) name = name.substring(0, semi).trim();
                if (!name.isEmpty()) return name;
            }
        }
        return url.contains("/api/zip") ? "HomeLink-ovpn.zip" : "vpngate.ovpn";
    }

    /** Android 10+ 经 MediaStore 存到「下载/HomeLink」，以下存 App 外部文件目录。 */
    private String saveToDownloads(String name, byte[] data) throws Exception {
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, name);
            values.put(MediaStore.Downloads.RELATIVE_PATH,
                    Environment.DIRECTORY_DOWNLOADS + "/HomeLink");
            Uri uri = getContentResolver().insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) throw new Exception("无法创建下载文件");
            OutputStream out = getContentResolver().openOutputStream(uri);
            if (out == null) throw new Exception("无法打开下载文件");
            out.write(data);
            out.close();
            return "下载/HomeLink/" + name;
        }
        File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) dir = getFilesDir();
        File file = new File(dir, name);
        FileOutputStream out = new FileOutputStream(file);
        out.write(data);
        out.close();
        return file.getAbsolutePath();
    }

    /* ---------------- VPN 授权链 ---------------- */

    private void startVpnPoller() {
        vpnPollerRunning = true;
        new Thread(new Runnable() {
            @Override public void run() {
                while (vpnPollerRunning) {
                    try { Thread.sleep(1500); } catch (InterruptedException e) { return; }
                    if (!vpnPollerRunning || vpnPromptShowing || LinkVpnService.running) continue;
                    String status = fetchStatusText();
                    if (status != null && status.contains("\"vpnWant\":true")) {
                        ui.post(new Runnable() {
                            @Override public void run() { requestVpn(); }
                        });
                    }
                }
            }
        }, "homelink-vpn-poll").start();
    }

    private String fetchStatusText() {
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

    private void requestVpn() {
        if (vpnPromptShowing || LinkVpnService.running) return;
        try {
            Intent prepare = VpnService.prepare(this);
            if (prepare == null) {
                startService(new Intent(this, LinkVpnService.class));
            } else {
                vpnPromptShowing = true;
                startActivityForResult(prepare, REQ_VPN);
            }
        } catch (Exception e) {
            sendVpnDenied();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_VPN) return;
        vpnPromptShowing = false;
        if (resultCode == RESULT_OK) {
            try {
                startService(new Intent(this, LinkVpnService.class));
            } catch (Exception e) {
                sendVpnDenied();
            }
        } else {
            Toast.makeText(this, "没有 VPN 授权就只能用本地代理端口", Toast.LENGTH_LONG).show();
            sendVpnDenied();
        }
    }

    /** 向 Go 的 fd socket 发 'D'：用户拒绝或 TUN 建立失败，别让它干等超时。 */
    private void sendVpnDenied() {
        new Thread(new Runnable() {
            @Override public void run() {
                LocalSocket socket = new LocalSocket();
                try {
                    File sock = new File(new File(getFilesDir(), "link"), "vpn-fd.sock");
                    socket.connect(new LocalSocketAddress(
                            sock.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
                    OutputStream out = socket.getOutputStream();
                    out.write('D');
                    out.flush();
                } catch (Exception ignored) {
                } finally {
                    try { socket.close(); } catch (Exception ignored) { }
                }
            }
        }, "homelink-vpn-denied").start();
    }

    /* ---------------- BUG 报告与退出 ---------------- */

    private void saveAndShareBug(final String text) {
        new Thread(new Runnable() {
            @Override public void run() {
                String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
                final String name = "HomeLink-BUG-" + stamp + ".txt";
                Uri shareUri = null;
                String where = null;
                try {
                    if (Build.VERSION.SDK_INT >= 29) {
                        ContentValues values = new ContentValues();
                        values.put(MediaStore.Downloads.DISPLAY_NAME, name);
                        values.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
                        values.put(MediaStore.Downloads.RELATIVE_PATH,
                                Environment.DIRECTORY_DOWNLOADS + "/HomeLink");
                        shareUri = getContentResolver().insert(
                                MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                        if (shareUri != null) {
                            OutputStream out = getContentResolver().openOutputStream(shareUri);
                            if (out != null) {
                                out.write(text.getBytes("UTF-8"));
                                out.close();
                            }
                            where = "下载/HomeLink/" + name;
                        }
                    } else {
                        File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                        if (dir == null) dir = getFilesDir();
                        File file = new File(dir, name);
                        FileOutputStream out = new FileOutputStream(file);
                        out.write(text.getBytes("UTF-8"));
                        out.close();
                        shareUri = Uri.fromFile(file);
                        where = file.getAbsolutePath();
                    }
                } catch (Exception ignored) {
                }
                final Uri uri = shareUri;
                final String savedTo = where;
                ui.post(new Runnable() {
                    @Override public void run() {
                        if (savedTo != null) {
                            Toast.makeText(MainActivity.this,
                                    "报告已保存到 " + savedTo, Toast.LENGTH_LONG).show();
                        }
                        Intent share = new Intent(Intent.ACTION_SEND);
                        if (uri != null) {
                            share.setType("text/plain");
                            share.putExtra(Intent.EXTRA_STREAM, uri);
                            share.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        } else {
                            share.setType("text/plain");
                            share.putExtra(Intent.EXTRA_TEXT, text);
                        }
                        try {
                            startActivity(Intent.createChooser(share, "分享 BUG 报告"));
                        } catch (Exception ignored) {
                        }
                    }
                });
            }
        }, "homelink-bug").start();
    }

    private void completeExit() {
        vpnPollerRunning = false;
        try {
            Intent stop = new Intent(this, LinkVpnService.class);
            stop.setAction(LinkVpnService.ACTION_STOP);
            startService(stop);
        } catch (Exception ignored) {
        }
        try { stopService(new Intent(this, LinkVpnService.class)); } catch (Exception ignored) { }
        try { stopService(new Intent(this, PanelService.class)); } catch (Exception ignored) { }
        Toast.makeText(this, "家链已退出", Toast.LENGTH_SHORT).show();
        finishAndRemoveTask();
        // 给拆除留一点时间，再杀进程确保通知与 VPN 图标消失。
        ui.postDelayed(new Runnable() {
            @Override public void run() {
                android.os.Process.killProcess(android.os.Process.myPid());
            }
        }, 600);
    }

    /** 面板 JS 桥：只连面板页面与 Java，不直连 Go。 */
    private class Bridge {
        @JavascriptInterface
        public void exitApp() {
            ui.post(new Runnable() {
                @Override public void run() { completeExit(); }
            });
        }

        @JavascriptInterface
        public void shareBugReport(final String text) {
            ui.post(new Runnable() {
                @Override public void run() { saveAndShareBug(text == null ? "" : text); }
            });
        }

        /** 谷歌登录必须在系统浏览器/Custom Tab 打开，不能在 WebView 里登。 */
        @JavascriptInterface
        public void openExternal(final String url) {
            ui.post(new Runnable() {
                @Override public void run() {
                    if (url == null || !url.startsWith("https://accounts.google.com/")) {
                        Toast.makeText(MainActivity.this,
                                "登录地址无效，请重新点谷歌登录", Toast.LENGTH_LONG).show();
                        return;
                    }
                    try {
                        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                        intent.addCategory(Intent.CATEGORY_BROWSABLE);
                        startActivity(intent);
                    } catch (Exception e) {
                        Toast.makeText(MainActivity.this,
                                "没有可用的浏览器打开谷歌登录", Toast.LENGTH_LONG).show();
                    }
                }
            });
        }

        @JavascriptInterface
        public void copyText(final String text) {
            ui.post(new Runnable() {
                @Override public void run() {
                    ClipboardManager cm =
                            (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("HomeLink", text == null ? "" : text));
                    }
                }
            });
        }
    }
}
