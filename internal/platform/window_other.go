//go:build !windows

package platform

// RunNativeWindow 在非 Windows 上恒返回 false，调用方走后台加浏览器流程
// （安卓由壳 App 承载 WebView）。
func RunNativeWindow(addr string, serve func() error, alive func() bool, shutdown func()) bool {
	return false
}

// AcquireInstanceMutex 在非 Windows 上为空操作。
func AcquireInstanceMutex() {}
