// Package diag 提供内存日志环、隐私设置、报告脱敏与数据重置。
package diag

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const ringCap = 256 * 1024

// LogRing 是上限 256KiB 的内存日志环；零日志关闭时同时写 homelink.log。
type LogRing struct {
	mu      sync.Mutex
	dir     string
	zeroLog bool
	buf     []byte
	file    *os.File
	closed  bool
}

func NewLogRing(dir string, zeroLog bool) *LogRing {
	r := &LogRing{dir: dir, zeroLog: zeroLog}
	if zeroLog {
		_ = os.Remove(r.logPath())
	} else {
		r.openFileLocked()
	}
	return r
}

func (r *LogRing) logPath() string { return filepath.Join(r.dir, "homelink.log") }

func (r *LogRing) openFileLocked() {
	if r.file != nil || r.dir == "" {
		return
	}
	_ = os.MkdirAll(r.dir, 0o700)
	f, err := os.OpenFile(r.logPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		r.file = f
	}
}

func (r *LogRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return len(p), nil
	}
	r.buf = append(r.buf, p...)
	if len(r.buf) > ringCap {
		r.buf = append([]byte(nil), r.buf[len(r.buf)-ringCap:]...)
		if i := indexByte(r.buf, '\n'); i >= 0 && i < len(r.buf)-1 {
			r.buf = r.buf[i+1:]
		}
	}
	if !r.zeroLog {
		r.openFileLocked()
		if r.file != nil {
			_, _ = r.file.Write(p)
		}
	}
	return len(p), nil
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// Logf 写一行带时间戳的引擎事件日志。
func (r *LogRing) Logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...) + "\n"
	_, _ = r.Write([]byte(line))
}

// Tail 返回内存环最后 n 行（n<=0 返回全部）。
func (r *LogRing) Tail(n int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := string(r.buf)
	if n <= 0 {
		return s
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return ""
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (r *LogRing) ZeroLog() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.zeroLog
}

// SetZeroLog 切换零日志：开启立刻删日志文件（内存保留），关闭开始写文件。
func (r *LogRing) SetZeroLog(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zeroLog = on
	if on {
		if r.file != nil {
			_ = r.file.Close()
			r.file = nil
		}
		_ = os.Remove(r.logPath())
	} else if !r.closed {
		r.openFileLocked()
	}
}

// Close 退出收尾：零日志模式删文件并清内存。
func (r *LogRing) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
	if r.zeroLog {
		_ = os.Remove(r.logPath())
		r.buf = nil
	}
}

type privacyFile struct {
	ZeroLog   *bool `json:"zeroLog,omitempty"`
	GuideDone *bool `json:"guideDone,omitempty"`
}

// LoadPrivacy 读取 privacy.json；zeroLog 缺省为开。
func LoadPrivacy(dir string) (zeroLog, guideDone bool) {
	zeroLog = true
	data, err := os.ReadFile(filepath.Join(dir, "privacy.json"))
	if err != nil {
		return zeroLog, false
	}
	var p privacyFile
	if json.Unmarshal(data, &p) != nil {
		return zeroLog, false
	}
	if p.ZeroLog != nil {
		zeroLog = *p.ZeroLog
	}
	if p.GuideDone != nil {
		guideDone = *p.GuideDone
	}
	return zeroLog, guideDone
}

// SavePrivacy 原子写入 privacy.json（0600）。
func SavePrivacy(dir string, zeroLog, guideDone bool) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(privacyFile{ZeroLog: &zeroLog, GuideDone: &guideDone})
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "privacy.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "privacy.json"))
}
