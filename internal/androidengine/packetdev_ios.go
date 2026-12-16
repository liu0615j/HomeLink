//go:build ios

package androidengine

import (
	"context"
	"errors"
)

// acquirePacketDevice iOS 实现：包设备必须由 PacketTunnel 扩展在
// 启动核心前备好（内存包设备，经 NEPacketTunnelFlow 喂包/取包）。
// iOS 不让取 utun fd，也不跑子进程，没有安卓那条 fd 通道。
func (b *Backend) acquirePacketDevice(ctx context.Context) (PacketDevice, error) {
	if b.packetDev == nil {
		return nil, errors.New("iOS 包设备未就绪：扩展未传入内存包设备")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.vpnWant.Store(true) // 与安卓状态语义一致，StopWarp 时清除
	return b.packetDev, nil
}
