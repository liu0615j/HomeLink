package diag

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ValidateDataDir 校验数据目录路径安全：须以 link 结尾、深度足够、
// 解析符号链接后复检。不通过返回错误，调用方不得删除。
func ValidateDataDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("数据目录为空")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if filepath.Base(abs) != "link" {
		return "", fmt.Errorf("数据目录不以 link 结尾，拒绝清理：%s", abs)
	}
	if depth := len(strings.Split(abs, string(filepath.Separator))); depth < 4 {
		return "", fmt.Errorf("数据目录过浅，拒绝清理：%s", abs)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		resolved = filepath.Clean(resolved)
		if filepath.Base(resolved) != "link" {
			return "", fmt.Errorf("数据目录链接指向异常位置，拒绝清理：%s", resolved)
		}
		if depth := len(strings.Split(resolved, string(filepath.Separator))); depth < 4 {
			return "", fmt.Errorf("数据目录链接目标过浅，拒绝清理：%s", resolved)
		}
		return resolved, nil
	}
	return abs, nil
}

func keepOnReset(name string) bool {
	switch name {
	case "endpoints-cache.json", "warp-last-good.json":
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "mihomo") || strings.Contains(lower, "kernel")
}

// ResetData 清空数据目录直属条目（目录本身保留），不跟随链接删外部。
// keepKernel 时保留内核文件、endpoints-cache.json、warp-last-good.json。
func ResetData(dir string, keepKernel bool) error {
	target, err := ValidateDataDir(dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var failed []string
	for _, e := range entries {
		if keepKernel && keepOnReset(e.Name()) {
			continue
		}
		// RemoveAll 对符号链接只删链接本身，不跟随到目标。
		if err := os.RemoveAll(filepath.Join(target, e.Name())); err != nil {
			failed = append(failed, e.Name())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("以下条目未能删除：%s", strings.Join(failed, "、"))
	}
	return nil
}
