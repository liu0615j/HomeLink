//go:build !windows

package kernel

import (
	"os/exec"
	"syscall"
)

// hideCmd 让内核子进程脱离终端会话。
func hideCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
