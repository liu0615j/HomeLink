//go:build android || ios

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
