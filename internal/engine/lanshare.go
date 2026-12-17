package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"homelink/internal/lanshare"
	"homelink/internal/model"
)

// 局域网代理共享：默认关闭、不用密码、只允许私有网段，
// 只在自己家 Wi-Fi 打开。Windows 走 Mihomo allow-lan（见 kernel 配置），
// 安卓走 internal/lanshare 监听并经隧道拨号。共享只随连接存在。

func (a *App) lanShareOn() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lanShare
}

// setLanShare 保存开关并立即生效：桌面热重载内核配置，
// 安卓按连接状态起停监听。返回给面板看的说明。
func (a *App) setLanShare(on bool) string {
	a.mu.Lock()
	a.lanShare = on
	a.mu.Unlock()
	if on {
		a.writeTextFile("lanshare.txt", "1")
	} else {
		a.writeTextFile("lanshare.txt", "")
	}
	if a.android != nil {
		a.syncLanShareServer()
		if on {
			if addr := a.lanShareAddr(); addr != "" {
				return "代理共享已打开：" + addr + "（只在自己家 Wi-Fi 用）"
			}
			return "代理共享已打开，连上后同一 Wi-Fi 的设备填局域网地址就能用"
		}
		return "代理共享已关闭"
	}
	if a.kernel.Running() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := a.reloadConfig(ctx)
		cancel()
		if err != nil {
			return "代理共享设置已保存，热重载失败（" + err.Error() + "），重新连接后生效"
		}
	}
	if on {
		return "代理共享已打开。Windows 第一次可能弹防火墙「允许访问」，请点允许；只在自己家 Wi-Fi 用"
	}
	return "代理共享已关闭"
}

// syncLanShareServer 安卓：开关开 + 已连接 + 登录放行才监听，
// 否则关监听并断现有共享连接。
func (a *App) syncLanShareServer() {
	if a.android == nil {
		return
	}
	a.mu.Lock()
	connected := a.warpOn || a.homeOn
	on := a.lanShare
	a.mu.Unlock()
	if !on || !connected || a.authError() != nil {
		a.stopLanShareServer()
		return
	}
	a.lanMu.Lock()
	defer a.lanMu.Unlock()
	if a.lanServer != nil {
		return
	}
	srv, err := lanshare.NewServer(lanshare.Options{
		Addr:     fmt.Sprintf("0.0.0.0:%d", model.DefaultMixedPort),
		Dial:     a.android.DialContext,
		MaxConns: 64,
		Logf:     func(s string) { a.log.Logf("%s", s) },
	})
	if err != nil {
		a.lanNote = "代理共享启动失败：" + err.Error()
		return
	}
	if err := srv.Start(); err != nil {
		a.lanNote = "代理共享监听失败（端口可能被占）：" + err.Error()
		a.log.Logf("%s", a.lanNote)
		return
	}
	a.lanServer = srv
	a.lanNote = ""
	a.log.Logf("代理共享已监听 %s", a.lanShareAddr())
}

func (a *App) stopLanShareServer() {
	a.lanMu.Lock()
	srv := a.lanServer
	a.lanServer = nil
	a.lanMu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// lanIPFileName 是安卓 Java 壳写入局域网 IP 的文件名（HL_DATA_DIR 下）。
// 新版安卓限制普通进程用 netlink 枚举网卡，Go 子进程 net.Interfaces()
// 拿不到 wlan0 地址，Java 壳用 ConnectivityManager 取到后写这个文件兜底。
const lanIPFileName = "lan-ip.txt"

// readLanIPFile 读 Java 壳写的局域网 IP 文件；内容必须是私有 IPv4
// （非回环）才采用，文件缺失或内容非法返回空。
func readLanIPFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(string(data)))
	if err != nil || !addr.Is4() || addr.IsLoopback() || !lanshare.IsPrivateIP(addr) {
		return ""
	}
	return addr.String()
}

// lanShareAddr 当前局域网地址（IP:端口），拿不到局域网 IP 返回空。
func (a *App) lanShareAddr() string {
	ip := lanshare.LocalIPv4()
	if ip == "" {
		// a.dir 是 HL_DATA_DIR/link，文件在 HL_DATA_DIR 下；
		// Windows/iOS 没有这个文件，读不到即保持原行为。
		ip = readLanIPFile(filepath.Join(filepath.Dir(a.dir), lanIPFileName))
	}
	if ip == "" {
		return ""
	}
	port := model.DefaultMixedPort
	if a.android == nil {
		a.mu.Lock()
		port = a.mixedPort
		a.mu.Unlock()
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

// lanShareStatus 组装 status.lanShare。
func (a *App) lanShareStatus() map[string]any {
	a.mu.Lock()
	on := a.lanShare
	connected := a.warpOn || a.homeOn
	a.mu.Unlock()
	a.lanMu.Lock()
	serverActive := a.lanServer != nil
	note := a.lanNote
	a.lanMu.Unlock()

	active := false
	if a.android != nil {
		active = serverActive
	} else {
		active = on && connected && a.kernel.Running() && a.authError() == nil
	}
	addr := ""
	if on {
		addr = a.lanShareAddr()
	}
	if note == "" {
		switch {
		case !on:
			note = "已关闭。打开后同一 Wi-Fi 的设备填局域网地址就能走家链，不用密码，只在自己家 Wi-Fi 打开"
		case !connected:
			note = "已打开，连接成功后开始共享"
		case addr == "":
			note = "没找到局域网地址，请确认已连上 Wi-Fi"
		case active:
			note = "共享中：同一 Wi-Fi 的设备填这个地址走家链。只在自己家 Wi-Fi 打开，公共 Wi-Fi 不要开"
		default:
			note = "已打开，正在准备共享"
		}
	}
	return map[string]any{
		"on": on, "active": active, "addr": addr, "note": note,
	}
}
