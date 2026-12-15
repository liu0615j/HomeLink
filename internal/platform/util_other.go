//go:build !windows

package platform

import (
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
)

// HideCmd 让子进程脱离终端会话（新会话），不随终端关闭被带走。
func HideCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// OpenBrowser 用系统默认浏览器打开 URL，失败静默。
func OpenBrowser(url string) {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("open", url)
	} else {
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil && runtime.GOOS != "darwin" {
		_ = exec.Command("open", url).Start()
	}
}

// Notify 在非 Windows 上把通知打印到标准输出。
func Notify(title, msg string) {
	fmt.Printf("[%s] %s\n", title, msg)
}
