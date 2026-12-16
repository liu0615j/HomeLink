//go:build !windows

package platform

import "net/url"

// SetSystemProxy 在非 Windows 上为空操作（接管走 TUN 或仅端口）。
func SetSystemProxy(addr string) error { return nil }

// RestoreSystemProxy 在非 Windows 上为空操作。
func RestoreSystemProxy(ownAddr string) error { return nil }

// RecoverSystemProxy 在非 Windows 上为空操作。
func RecoverSystemProxy(ownAddr string) (string, error) {
	return "已恢复原网络（连接状态不变）", nil
}

// ClearStaleOwnProxy 在非 Windows 上为空操作。
func ClearStaleOwnProxy(ownAddr string) {}

// SystemProxyPointsAt 在非 Windows 上无法判断（known=false）。
func SystemProxyPointsAt(ownAddr string) (points, known bool) { return false, false }

// SystemProxyLoopbackPorts 非 Windows 无系统代理注册表，返回空。
func SystemProxyLoopbackPorts(ownAddr string) []int { return nil }

// CurrentSystemProxyURL 非 Windows 无系统代理注册表，返回 nil（直连；
// 安卓/iOS 靠隧道/系统网络）。
func CurrentSystemProxyURL(scheme string) *url.URL { return nil }
