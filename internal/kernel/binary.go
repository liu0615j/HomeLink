package kernel

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"homelink/internal/model"
)

// 内嵌内核包放在包内 assets/ 目录：正式构建时由 CI 放入官方
// mihomo-windows-amd64-compatible.zip（Windows）或同名 .gz（其他平台）。
// 仓库里只有 .gitkeep 占位时 embed 整个目录仍可编译，运行时查不到包
// 就走官方 release 下载。
//
//go:embed all:assets
var embeddedAssets embed.FS

const (
	minKernelSize   = 1 << 20 // 1 MiB，外置/已释放内核的最小合理大小
	maxDownloadSize = 64 << 20
	downloadTimeout = 120 * time.Second
)

// embeddedArchive 返回内嵌包的文件名与内容；没有内嵌包时 ok=false。
func embeddedArchive() (name string, data []byte, ok bool) {
	entries, err := embeddedAssets.ReadDir("assets")
	if err != nil {
		return "", nil, false
	}
	wantExt := ".gz"
	if runtime.GOOS == "windows" {
		wantExt = ".zip"
	}
	// 先找本平台的包，找不到再退而求其次认任意 zip/gz。
	for _, pass := range []bool{true, false} {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := strings.ToLower(e.Name())
			if !strings.HasSuffix(n, ".zip") && !strings.HasSuffix(n, ".gz") {
				continue
			}
			if pass && !strings.HasSuffix(n, wantExt) {
				continue
			}
			data, err := embeddedAssets.ReadFile("assets/" + e.Name())
			if err == nil && len(data) > 0 {
				return e.Name(), data, true
			}
		}
	}
	return "", nil, false
}

// unpackArchive 从 zip/gz 包里取出内核可执行文件字节。
func unpackArchive(name string, data []byte) ([]byte, error) {
	if strings.HasSuffix(strings.ToLower(name), ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, fmt.Errorf("打开内核 zip 包失败: %w", err)
		}
		var best *zip.File
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			base := strings.ToLower(filepath.Base(f.Name))
			if !strings.Contains(base, "mihomo") {
				continue
			}
			if best == nil || f.UncompressedSize64 > best.UncompressedSize64 {
				best = f
			}
		}
		if best == nil {
			return nil, fmt.Errorf("内核 zip 包里没有找到 mihomo 可执行文件")
		}
		rc, err := best.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, maxDownloadSize))
	}
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("打开内核 gz 包失败: %w", err)
	}
	defer gr.Close()
	return io.ReadAll(io.LimitReader(gr, maxDownloadSize))
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// kernelFileName 是数据目录里释放出的内核文件名，带版本与 compatible 后缀。
func kernelFileName() string {
	name := "mihomo-" + model.KernelVersion + "-compatible"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// releaseAssetName 拼官方 release 的资产名（MetaCubeX/mihomo）。
func releaseAssetName() string {
	arch := runtime.GOARCH
	switch runtime.GOOS {
	case "windows":
		return fmt.Sprintf("mihomo-windows-%s-compatible-%s.zip", arch, model.KernelVersion)
	case "android":
		return fmt.Sprintf("mihomo-android-arm64-v8-%s.gz", model.KernelVersion)
	default:
		return fmt.Sprintf("mihomo-%s-%s-compatible-%s.gz", runtime.GOOS, arch, model.KernelVersion)
	}
}

// installBinary 把内核字节以临时文件+fsync+哈希校验+原子改名落到 dest。
func installBinary(dest string, payload []byte) error {
	if len(payload) <= minKernelSize {
		return fmt.Errorf("内核文件异常偏小（%d 字节），拒绝安装", len(payload))
	}
	wantHash := sha256Hex(payload)
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mihomo-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	gotHash, size, err := fileSHA256(tmpName)
	if err != nil {
		return err
	}
	if gotHash != wantHash || size != int64(len(payload)) {
		return fmt.Errorf("内核释放校验失败（大小或 SHA256 不符），已丢弃")
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return err
	}
	return os.Rename(tmpName, dest)
}

// smokeTest 跑一次 -v 确认内核能执行。
func smokeTest(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-v")
	hideCmd(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("内核冒烟测试（-v）失败: %v，输出: %s", err, tailLines(string(out), 3))
	}
	return nil
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// EnsureBinary 保证内核就位并返回其路径：
// HL_KERNEL_PATH 外置优先；其次校验数据目录已有文件；
// 不完整则删掉重释内嵌包；无内嵌包时从官方 release 下载。
func (m *Manager) EnsureBinary(ctx context.Context) (string, error) {
	return m.ensureBinary(ctx, false)
}

// ensureBinary 的 force=true 用于崩溃后强制重释（跳过已有文件校验）。
func (m *Manager) ensureBinary(ctx context.Context, force bool) (string, error) {
	if ext := os.Getenv("HL_KERNEL_PATH"); ext != "" {
		// 外置内核（如安卓 APK 内）只查存在与大小，绝不释放/删除。
		st, err := os.Stat(ext)
		if err != nil {
			return "", fmt.Errorf("HL_KERNEL_PATH 指向的内核不存在: %w", err)
		}
		if st.Size() <= minKernelSize {
			return "", fmt.Errorf("HL_KERNEL_PATH 指向的内核异常偏小（%d 字节）", st.Size())
		}
		m.setBinaryPath(ext, true)
		return ext, nil
	}

	dest := filepath.Join(m.dir, kernelFileName())

	// 内嵌包先解出来算期望哈希，既校验已有文件也供重释。
	var payload []byte
	var payloadHash string
	if name, data, ok := embeddedArchive(); ok {
		p, err := unpackArchive(name, data)
		if err != nil {
			return "", err
		}
		payload = p
		payloadHash = sha256Hex(p)
	}

	if !force {
		if st, err := os.Stat(dest); err == nil && st.Size() > minKernelSize {
			if payload != nil {
				// 有内嵌包：大小精确匹配且 SHA256 一致才算完整。
				hash, size, herr := fileSHA256(dest)
				if herr == nil && size == int64(len(payload)) && hash == payloadHash {
					if err := smokeTest(ctx, dest); err == nil {
						m.setBinaryPath(dest, false)
						return dest, nil
					}
				}
			} else {
				// 无内嵌包（此前下载的）：只查大小，冒烟通过即可用。
				if err := smokeTest(ctx, dest); err == nil {
					m.setBinaryPath(dest, false)
					return dest, nil
				}
			}
		}
	}

	// 不完整或强制重释：删掉重来。
	_ = os.Remove(dest)
	if payload == nil {
		p, err := m.downloadKernel(ctx)
		if err != nil {
			return "", err
		}
		payload = p
	}
	if err := installBinary(dest, payload); err != nil {
		return "", err
	}
	// 释放结果再比一次哈希，防落盘损坏。
	hash, size, err := fileSHA256(dest)
	if err != nil {
		return "", err
	}
	if size != int64(len(payload)) || hash != sha256Hex(payload) {
		_ = os.Remove(dest)
		return "", fmt.Errorf("内核释放后校验失败（大小或 SHA256 不符）")
	}
	if err := smokeTest(ctx, dest); err != nil {
		return "", err
	}
	m.setBinaryPath(dest, false)
	return dest, nil
}

// downloadKernel 从官方 release 下载本平台内核包并解出可执行文件。
func (m *Manager) downloadKernel(ctx context.Context) ([]byte, error) {
	asset := releaseAssetName()
	url := "https://github.com/MetaCubeX/mihomo/releases/download/" + model.KernelVersion + "/" + asset
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载内核失败: %w（也可手动把官方 %s 放到数据目录）", err, asset)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("下载内核失败: HTTP %d（也可手动把官方 %s 放到数据目录）", resp.StatusCode, asset)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadSize+1))
	if err != nil {
		return nil, fmt.Errorf("下载内核失败: %w", err)
	}
	if len(data) > maxDownloadSize {
		return nil, fmt.Errorf("下载的内核包超过 %d MiB 上限", maxDownloadSize>>20)
	}
	return unpackArchive(asset, data)
}
