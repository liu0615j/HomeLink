//go:build android

package androidengine

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/api"
	"github.com/quic-go/quic-go"

	"homelink/internal/model"
)

// warpTLSConfig 由账户密钥构造 MASQUE TLS 配置：自签客户端证书
// （CN=HomeLink，有效期 -1h..+24h）+ usque PrepareTlsConfig。
func warpTLSConfig(acct model.WarpAccount) (*tls.Config, error) {
	privDER, err := base64.StdEncoding.DecodeString(acct.PrivateKey)
	if err != nil {
		return nil, errors.New("账户私钥损坏，请重新注册或导入备份")
	}
	priv, err := x509.ParseECPrivateKey(privDER)
	if err != nil {
		return nil, errors.New("账户私钥损坏，请重新注册或导入备份")
	}
	pubDER, err := base64.StdEncoding.DecodeString(acct.PublicKey)
	if err != nil {
		return nil, errors.New("账户公钥损坏，请重新注册或导入备份")
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return nil, errors.New("账户公钥损坏，请重新注册或导入备份")
	}
	peerPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("账户公钥损坏，请重新注册或导入备份")
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: model.AppName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("生成客户端证书失败: %w", err)
	}
	return api.PrepareTlsConfig(priv, peerPub, [][]byte{der}, model.MasqueSNI, false)
}

// warpQUICConfig 是 CONNECT-IP 的 QUIC 参数。
//
// 注：上游 quic-go 只有 Reno 拥塞控制、无 BBR 也无可插拔接口；
// 本实现接受 Reno，高延迟丢包路径吞吐会受影响（见规格说明）。
func warpQUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:                true,
		KeepAlivePeriod:                25 * time.Second,
		InitialPacketSize:              1280,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
		MaxIdleTimeout:                 60 * time.Second,
	}
}

// connectTunnel 统一封装 usque ConnectTunnel（H3=QUIC/UDP，H2=TCP）。
func connectTunnel(ctx context.Context, tlsCfg *tls.Config, endpoint net.Addr, useH2 bool) (func(), *connectip.Conn, *http.Response, error) {
	return api.ConnectTunnel(ctx, tlsCfg, warpQUICConfig(), model.MasqueConnectURI, endpoint, useH2)
}

// endpointAddr 把端点转成拨号地址；主机必须是 IP 字面量。
func endpointAddr(e model.Endpoint, tcp bool) (net.Addr, error) {
	ip, err := netip.ParseAddr(e.Host)
	if err != nil {
		return nil, fmt.Errorf("端点主机不是 IP 字面量: %s", e.Host)
	}
	if tcp {
		return &net.TCPAddr{IP: ip.AsSlice(), Port: e.Port}, nil
	}
	return &net.UDPAddr{IP: ip.AsSlice(), Port: e.Port}, nil
}

// requestTunFd 在 link/vpn-fd.sock 上等 Java 壳传 TUN fd：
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
