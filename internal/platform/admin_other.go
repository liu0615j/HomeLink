//go:build !windows

package platform

import (
	"errors"
	"os"
)

// IsAdmin 在非 Windows 上即有效用户 ID 是否为 0。
func IsAdmin() bool { return os.Geteuid() == 0 }

// Elevate 在非 Windows 上不做自动提权，提示手动以管理员/root 重跑。
func Elevate() error {
	return errors.New("当前平台不支持自动提权，请以管理员/root 身份手动重新运行")
}
