//go:build !windows

package platform

// SetSystemProxy 在非 Windows 上为空操作（接管走 TUN 或仅端口）。
func SetSystemProxy(addr string) error { return nil }

// RestoreSystemProxy 在非 Windows 上为空操作。
func RestoreSystemProxy() error { return nil }

// RecoverSystemProxy 在非 Windows 上为空操作。
func RecoverSystemProxy(ownAddr string) (string, error) {
	return "已恢复原网络（连接状态不变）", nil
}

// ClearStaleOwnProxy 在非 Windows 上为空操作。
func ClearStaleOwnProxy(ownAddr string) {}
