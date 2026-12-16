package platform

import (
	"errors"
	"os/exec"
	"runtime"
	"testing"
)

func TestPlatformBasics(t *testing.T) {
	_ = IsAdmin() // 不应 panic
	cmd := exec.Command("true")
	HideCmd(cmd)
	if cmd.SysProcAttr == nil {
		t.Errorf("HideCmd 应设置 SysProcAttr")
	}
	if runtime.GOOS != "windows" {
		if _, _, err := SaveDialog("a.json", "JSON", "json", "保存"); !errors.Is(err, ErrSaveUnsupported) {
			t.Errorf("非 Windows SaveDialog 应返回 ErrSaveUnsupported，得到 %v", err)
		}
		if RunNativeWindow("127.0.0.1:8767", nil, nil, nil) {
			t.Errorf("非 Windows RunNativeWindow 应返回 false")
		}
		if KillOrphanKernel([]int{17890}) {
			t.Errorf("非 Windows KillOrphanKernel 应返回 false")
		}
		if err := SetSystemProxy("127.0.0.1:17890"); err != nil {
			t.Errorf("非 Windows SetSystemProxy 应为空操作: %v", err)
		}
		if err := RestoreSystemProxy("127.0.0.1:17890"); err != nil {
			t.Errorf("非 Windows RestoreSystemProxy 应为空操作: %v", err)
		}
	}
}
