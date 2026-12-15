package kernel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Manager 管一个 Mihomo 内核进程的生命周期。
type Manager struct {
	dir  string
	logw io.Writer

	mu         sync.Mutex
	cmd        *exec.Cmd
	proc       *procState
	secret     string
	mixed      int
	ctrl       int
	dns        int
	binaryPath string
	external   bool // HL_KERNEL_PATH 外置内核，不可删
	logTail    *tailBuffer
}

// NewManager 在数据目录 dir 下管理内核，内核日志写到 logw（可为 nil）。
func NewManager(dir string, logw io.Writer) *Manager {
	if logw == nil {
		logw = io.Discard
	}
	return &Manager{dir: dir, logw: logw, logTail: &tailBuffer{max: 8192}}
}

func (m *Manager) setBinaryPath(path string, external bool) {
	m.mu.Lock()
	m.binaryPath = path
	m.external = external
	m.mu.Unlock()
}

// ConfigPath 是数据目录里 config.yaml 的路径。
func (m *Manager) ConfigPath() string { return filepath.Join(m.dir, "config.yaml") }

// Running 报告内核进程是否活着。
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd == nil || m.cmd.Process == nil || m.proc == nil {
		return false
	}
	select {
	case <-m.proc.done:
		return false
	default:
		return true
	}
}

// Secret 返回当前内核的控制 API secret。
func (m *Manager) Secret() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.secret
}

// Ports 返回当前内核的混合/控制/DNS 端口。
func (m *Manager) Ports() (mixed, ctrl, dns int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mixed, m.ctrl, m.dns
}

// Start 写配置、预检并拉起内核，等端口就绪。
// 进程在就绪前崩溃时删缓存重释一次再重试。
func (m *Manager) Start(ctx context.Context, cfgYAML, secret string, mixed, ctrl, dns int, tunFD int) error {
	binPath, err := m.EnsureBinary(ctx)
	if err != nil {
		return err
	}
	m.Stop()

	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	cfgPath := m.ConfigPath()
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		return fmt.Errorf("写内核配置失败: %w", err)
	}
	// 配置含密钥，旧文件权限可能更宽，强制收紧。
	_ = os.Chmod(cfgPath, 0o600)

	// 启动前清掉内核缓存三件套，防旧选择/假 IP 锁死。
	for _, name := range []string{"cache.db", "cache.db-shm", "cache.db-wal"} {
		_ = os.Remove(filepath.Join(m.dir, name))
	}

	if tunFD < 0 {
		if err := m.precheck(ctx, binPath, cfgPath); err != nil {
			return err
		}
	}

	m.mu.Lock()
	m.secret = secret
	m.mixed, m.ctrl, m.dns = mixed, ctrl, dns
	m.mu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		err := m.launchAndWait(ctx, binPath, cfgPath, mixed, ctrl, tunFD)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return err
		}
		// 就绪前崩溃：非外置内核删掉重释一次（疑似杀毒拦截/文件损坏）。
		// 就绪超时（如端口被占）不重释，直接报错。
		if attempt == 0 && errors.Is(err, errKernelExited) && !m.isExternal() {
			m.Stop()
			p, rerr := m.ensureBinary(ctx, true)
			if rerr != nil {
				return fmt.Errorf("%v；重释内核也失败: %w", err, rerr)
			}
			binPath = p
			continue
		}
		break
	}
	m.Stop()
	return fmt.Errorf("%v。排查提示：若杀毒软件拦截了内核进程，请把本程序与数据目录加入信任/白名单后重试。内核日志尾：\n%s",
		lastErr, m.logTail.String())
}

func (m *Manager) isExternal() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.external
}

// precheck 跑 mihomo -t 校验配置，失败报输出尾 3 行。
func (m *Manager) precheck(ctx context.Context, binPath, cfgPath string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "-t", "-d", m.dir, "-f", cfgPath)
	hideCmd(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("内核配置预检失败: %s", tailLines(string(out), 3))
	}
	return nil
}

// launchAndWait 拉起进程并等混合或控制端口任一可连（硬超时 10 秒）。
func (m *Manager) launchAndWait(ctx context.Context, binPath, cfgPath string, mixed, ctrl, tunFD int) error {
	cmd := exec.Command(binPath, "-d", m.dir, "-f", cfgPath)
	hideCmd(cmd)
	w := io.MultiWriter(m.logw, m.logTail)
	cmd.Stdout = w
	cmd.Stderr = w
	if tunFD >= 0 {
		// 子进程里继承为 fd 3，配置 file-descriptor 与之对应。
		cmd.ExtraFiles = []*os.File{os.NewFile(uintptr(tunFD), "tun")}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("拉起内核失败: %w", err)
	}
	proc := &procState{done: make(chan struct{})}
	go func() {
		proc.err = cmd.Wait()
		close(proc.done)
	}()

	m.mu.Lock()
	m.cmd = cmd
	m.proc = proc
	m.mu.Unlock()

	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-proc.done:
			if proc.err != nil {
				return fmt.Errorf("%w: %v", errKernelExited, proc.err)
			}
			return errKernelExited
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if dialOK(mixed) || dialOK(ctrl) {
			return nil
		}
		if time.Now().After(deadline) {
			hint := ""
			if strings.Contains(m.logTail.String(), "address already in use") ||
				strings.Contains(m.logTail.String(), "bind:") {
				hint = "（端口被占用，请关掉占用端口的程序后重试）"
			}
			return fmt.Errorf("内核 10 秒内未就绪%s", hint)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func dialOK(port int) bool {
	if port <= 0 {
		return false
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// Stop 杀掉内核进程（幂等）。
func (m *Manager) Stop() {
	m.mu.Lock()
	cmd, proc := m.cmd, m.proc
	m.cmd = nil
	m.proc = nil
	m.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	if proc != nil {
		select {
		case <-proc.done:
		case <-time.After(3 * time.Second):
		}
	}
}

var errKernelExited = errors.New("内核进程提前退出")

type procState struct {
	done chan struct{}
	err  error
}

// tailBuffer 只保留最后 max 字节的日志，供报错时附尾巴。
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append([]byte{}, t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimRight(string(t.buf), "\n")
}
