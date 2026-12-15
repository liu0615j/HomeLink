//go:build windows

package platform

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"homelink/internal/model"
)

var (
	user32          = windows.NewLazySystemDLL("user32.dll")
	procMessageBoxW = user32.NewProc("MessageBoxW")
)

// HideCmd 让子进程不弹黑窗口。
func HideCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
}

// OpenBrowser 用系统默认浏览器打开 URL，失败静默。
func OpenBrowser(url string) {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	HideCmd(cmd)
	_ = cmd.Start()
}

// Notify 弹一个信息框通知（异步，不阻塞调用方）。
func Notify(title, msg string) {
	if title == "" {
		title = model.AppNameCN + " " + model.AppName
	}
	go func() {
		t, _ := windows.UTF16PtrFromString(title)
		m, _ := windows.UTF16PtrFromString(msg)
		procMessageBoxW.Call(0,
			uintptr(unsafe.Pointer(m)),
			uintptr(unsafe.Pointer(t)),
			0x40) // MB_ICONINFORMATION
	}()
}
