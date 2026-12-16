//go:build android

package androidengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// requestTunFd 在数据目录的 vpn-fd.sock 上等 Java 壳传 TUN fd：
// 先建监听再置 vpnWant，60s 超时、500ms 分片检查取消。
// 协议：'F'+SCM_RIGHTS fd = 成功；'D' = 用户拒绝/建 TUN 失败。
func (b *Backend) requestTunFd(ctx context.Context, sockPath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("建立 VPN fd 监听失败: %w", err)
	}
	defer func() {
		ln.Close()
		_ = os.Remove(sockPath)
	}()
	b.vpnWant.Store(true) // 监听就绪后才置标志，Java 看到即可连
	deadline := time.Now().Add(60 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			b.vpnWant.Store(false)
			return nil, fmt.Errorf("等待 VPN 权限已取消: %w", err)
		}
		if time.Now().After(deadline) {
			b.vpnWant.Store(false)
			return nil, errors.New("等 VPN 权限超时：请在系统弹窗中允许 VPN 连接后重试")
		}
		_ = ln.SetDeadline(time.Now().Add(500 * time.Millisecond))
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			b.vpnWant.Store(false)
			return nil, fmt.Errorf("等待 VPN fd 失败: %w", err)
		}
		f, denied, err := recvTunFd(conn)
		conn.Close()
		if denied {
			b.vpnWant.Store(false)
			return nil, errors.New("用户拒绝了 VPN 权限，连接未建立")
		}
		if err != nil {
			b.log("收到无效的 VPN fd 连接，继续等待: %v", err)
			continue
		}
		return f, nil // vpnWant 保持 true，StopWarp 时清除
	}
}

// recvTunFd 从一条 Unix 连接收 'F'+fd 或 'D'。
func recvTunFd(conn *net.UnixConn) (f *os.File, denied bool, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 1)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, false, err
	}
	if n >= 1 && buf[0] == 'D' {
		return nil, true, nil
	}
	if oobn == 0 {
		return nil, false, errors.New("连接未附带 fd")
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, false, err
	}
	for _, msg := range msgs {
		fds, err := syscall.ParseUnixRights(&msg)
		if err == nil && len(fds) > 0 {
			return os.NewFile(uintptr(fds[0]), "android-tun"), false, nil
		}
	}
	return nil, false, errors.New("控制消息里没有 fd")
}
