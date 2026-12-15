//go:build !windows

package platform

// KillOrphanKernel 在非 Windows 上恒返回未杀，端口被占走自动换端口路径。
func KillOrphanKernel(ports []int) bool { return false }
