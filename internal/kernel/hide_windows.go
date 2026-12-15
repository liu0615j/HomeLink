//go:build windows

package kernel

import (
	"os/exec"
	"syscall"
)

// hideCmd 让内核子进程不弹黑窗口。
func hideCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
}
