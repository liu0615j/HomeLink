//go:build android

package androidengine

import (
	"context"
	"path/filepath"
)

// acquirePacketDevice 安卓实现：优先用预置包设备（测试/特殊壳），
// 否则经 Unix socket 向 Java 壳请求 VpnService 的 TUN fd。
// dataDir 本身已是 files/link（见 engine.DataDir），Java 壳连的也是
// files/link/vpn-fd.sock，这里不能再拼一层 link。
func (b *Backend) acquirePacketDevice(ctx context.Context) (PacketDevice, error) {
	if b.packetDev != nil {
		b.vpnWant.Store(true)
		return b.packetDev, nil
	}
	sockPath := filepath.Join(b.dataDir, "vpn-fd.sock")
	f, err := b.requestTunFd(ctx, sockPath)
	if err != nil {
		return nil, err
	}
	return &fdPacketDevice{f: f}, nil
}
