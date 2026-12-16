//go:build windows

package platform

import (
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"homelink/internal/model"
)

var (
	procFindWindowW         = user32.NewProc("FindWindowW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procSendMessageW        = user32.NewProc("SendMessageW")
	procSetWindowLongPtrW   = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW     = user32.NewProc("CallWindowProcW")
	procExtractIconExW      = shell32.NewProc("ExtractIconExW")
)

// instanceMutex 持有到进程退出，作单实例锁。
var instanceMutex windows.Handle

// webview2RuntimeInstalled 只读注册表三处 EdgeUpdate 客户端键的版本值，
// 不联网、不下载。版本非空且非 0.0.0.0 视为已装。
func webview2RuntimeInstalled() bool {
	const clsid = `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`
	keys := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + clsid},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\EdgeUpdate\Clients\` + clsid},
		{registry.CURRENT_USER, `Software\Microsoft\EdgeUpdate\Clients\` + clsid},
	}
	for _, k := range keys {
		key, err := registry.OpenKey(k.root, k.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		pv, _, err := key.GetStringValue("pv")
		key.Close()
		if err == nil && pv != "" && pv != "0.0.0.0" {
			return true
		}
	}
	return false
}

// AcquireInstanceMutex 持有单实例互斥量到进程退出（幂等）。
// 窗口模式由 RunNativeWindow 创建；--serve 后台模式（WebView2 缺失回退）
// 也要持有，安装程序靠 AppMutex=Local\HomeLink-Panel 检测家链是否在运行，
// 在运行就提示用户先正常退出，避免覆盖 exe 时强杀留下系统代理残留。
func AcquireInstanceMutex() {
	if instanceMutex != 0 {
		return
	}
	namePtr, _ := windows.UTF16PtrFromString(model.MutexName)
	if handle, err := windows.CreateMutex(nil, false, namePtr); err == nil || err == windows.ERROR_ALREADY_EXISTS {
		instanceMutex = handle
	}
}

// RunNativeWindow 打开 WebView2 原生窗口并阻塞到窗口退出，返回是否成功接管。
// addr 是面板监听地址（如 127.0.0.1:8767）；serve 起本地 HTTP 服务；
// alive 探活面板是否已在跑；shutdown 做干净退出（断连接、恢复代理等）。
// 返回 false 时调用方回退浏览器流程。
func RunNativeWindow(addr string, serve func() error, alive func() bool, shutdown func()) bool {
	// 1) 单实例：已有窗口则唤起并返回成功，本进程随即应退出。
	namePtr, _ := windows.UTF16PtrFromString(model.MutexName)
	handle, err := windows.CreateMutex(nil, false, namePtr)
	if err == windows.ERROR_ALREADY_EXISTS {
		titlePtr, _ := windows.UTF16PtrFromString(model.WindowTitle)
		hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
		if hwnd != 0 {
			procShowWindow.Call(hwnd, 9) // SW_RESTORE，取消最小化
			procShowWindow.Call(hwnd, 5) // SW_SHOW
			procSetForegroundWindow.Call(hwnd)
			return true
		}
		// 锁在但找不到窗口：推测旧版后台在跑，继续走接管流程。
		instanceMutex = handle
	} else if err == nil {
		instanceMutex = handle
	}
	// 互斥量创建本身失败不阻断启动，按单开处理。

	// 2) WebView2 运行时检测，缺失回退浏览器。
	if !webview2RuntimeInstalled() {
		Notify(model.AppNameCN+" "+model.AppName,
			"未检测到 WebView2 运行时，将改用浏览器打开面板。")
		return false
	}

	isAlive := func() bool { return alive != nil && alive() }

	// 3) 接管旧后台：让其干净退出并等它让口。
	if isAlive() {
		client := &http.Client{Timeout: 3 * time.Second}
		if resp, err := client.Post("http://"+addr+"/api/exit", "application/json", nil); err == nil {
			resp.Body.Close()
		}
		for i := 0; i < 20 && isAlive(); i++ {
			time.Sleep(250 * time.Millisecond)
		}
	}

	// 4) 本进程起服务并等存活。
	if !isAlive() {
		if serve != nil {
			go func() { _ = serve() }()
		}
		for i := 0; i < 40 && !isAlive(); i++ {
			time.Sleep(250 * time.Millisecond)
		}
		if !isAlive() {
			return false
		}
	}

	// 5) 建窗口。数据目录放用户缓存 HomeLink/webview2，取不到则传空。
	dataPath := ""
	if cache, err := os.UserCacheDir(); err == nil {
		dataPath = filepath.Join(cache, model.AppName, "webview2")
		_ = os.MkdirAll(dataPath, 0o700)
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		DataPath:  dataPath,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  model.WindowTitle,
			Width:  1100,
			Height: 760,
			Center: true,
		},
	})
	if w == nil {
		Notify(model.AppNameCN+" "+model.AppName, "原生窗口创建失败，将改用浏览器打开面板。")
		return false
	}
	hwnd := uintptr(w.Window())
	nativeWindowHandle = hwnd

	setWindowIcon(hwnd)
	subclassClose(hwnd, shutdown)

	w.Navigate("http://" + addr + "/")
	w.Run()
	w.Destroy()
	return true
}

// setWindowIcon 从自身 exe 提取图标（大、小各一）设到窗口上。
func setWindowIcon(hwnd uintptr) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	exePtr, _ := windows.UTF16PtrFromString(exe)
	var large, small uintptr
	procExtractIconExW.Call(
		uintptr(unsafe.Pointer(exePtr)), 0,
		uintptr(unsafe.Pointer(&large)),
		uintptr(unsafe.Pointer(&small)), 1)
	const wmSetIcon = 0x0080
	if large != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, 1, large) // ICON_BIG
	}
	if small != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, 0, small) // ICON_SMALL
	}
}

// subclassClose 子类化窗口过程拦截关闭消息：弹二选一询问，
// 选「是」干净退出进程，选「否」隐藏窗口后台继续守护。
func subclassClose(hwnd uintptr, shutdown func()) {
	const (
		wmClose     = 0x0010
		swHide      = 0
		mbYesNo     = 0x00000004
		mbIconQuest = 0x00000020
		idYes       = 6
	)
	var origProc uintptr
	callback := syscall.NewCallback(func(h uintptr, msg uint32, wParam, lParam uintptr) uintptr {
		if msg == wmClose {
			text, _ := windows.UTF16PtrFromString(
				"关闭窗口后如何处理？\n\n" +
					"选「是」：退出程序，并断开连接、恢复网络。\n" +
					"选「否」：隐藏窗口，程序在后台继续守护；再次打开程序即可唤回窗口。")
			title, _ := windows.UTF16PtrFromString(model.WindowTitle)
			r, _, _ := procMessageBoxW.Call(h,
				uintptr(unsafe.Pointer(text)),
				uintptr(unsafe.Pointer(title)),
				mbYesNo|mbIconQuest)
			if r == idYes {
				if shutdown != nil {
					shutdown()
				}
				os.Exit(0)
			}
			procShowWindow.Call(h, swHide)
			return 0
		}
		r, _, _ := procCallWindowProcW.Call(origProc, h, uintptr(msg), wParam, lParam)
		return r
	})
	gwlpWndProc := -4 // GWLP_WNDPROC
	orig, _, _ := procSetWindowLongPtrW.Call(hwnd, uintptr(gwlpWndProc), callback)
	origProc = orig
}
