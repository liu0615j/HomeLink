// HomeLink（家链）入口：服务模式 / 原生窗口模式 / 浏览器回退启动器。
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"homelink/internal/engine"
	"homelink/internal/model"
	"homelink/internal/nodes"
	"homelink/internal/platform"
)

func listenAddr() string {
	if v := strings.TrimSpace(os.Getenv("HL_LISTEN")); v != "" {
		return v
	}
	return model.DefaultPanelAddr
}

func serveMode() bool {
	if os.Getenv("HL_NO_BROWSER") == "1" {
		return true
	}
	for _, arg := range os.Args[1:] {
		if arg == "--serve" {
			return true
		}
	}
	return false
}

// alive 存活探测：GET /api/status 200 视为面板已在运行。
func alive(addr string) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/api/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func runServe(addr string, app *engine.App) error {
	// 后台模式也持有单实例互斥量，安装程序据此判断家链是否在运行。
	platform.AcquireInstanceMutex()
	// 走到这里说明已确认单实例（窗口模式已过互斥量/接管旧后台，
	// 或 --serve 后台模式），这时才清系统代理残留，不误伤活实例。
	// 面板地址已有活实例在应答时（重复 --serve）跳过，免得误清它的接管。
	if !alive(addr) {
		app.ClearStaleProxy()
	}
	nodes.InstallAndroidDNS()
	app.Nodes().LoadCache()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		_ = app.Nodes().Refresh(ctx)
	}()
	fmt.Printf("家链 HomeLink 面板：http://%s/\n", addr)
	return app.Serve(addr)
}

func main() {
	addr := listenAddr()
	if serveMode() {
		if err := runServe(addr, engine.NewApp()); err != nil {
			fmt.Fprintln(os.Stderr, "服务启动失败：", err)
			os.Exit(1)
		}
		return
	}

	// 无参数：先原生窗口，失败回退拉起 --serve 子进程 + 开浏览器
	app := engine.NewApp()
	if platform.RunNativeWindow(addr,
		func() error { return runServe(addr, app) },
		func() bool { return alive(addr) },
		func() { app.Shutdown() },
	) {
		return
	}
	if alive(addr) {
		platform.OpenBrowser("http://" + addr + "/")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		platform.Notify(model.WindowTitle, "找不到自身程序路径："+err.Error())
		return
	}
	cmd := exec.Command(exe, "--serve")
	platform.HideCmd(cmd)
	if err := cmd.Start(); err != nil {
		platform.Notify(model.WindowTitle, "后台服务启动失败："+err.Error())
		return
	}
	for i := 0; i < 40; i++ {
		if alive(addr) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	platform.OpenBrowser("http://" + addr + "/")
}
