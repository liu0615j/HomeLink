package androidengine

import (
	"errors"
	"io"
	"os"
	"sync"
)

// PacketDevice 是移动引擎与系统 TUN 之间的包设备抽象：
// 安卓实现包住 VpnService 传来的 TUN fd；iOS 实现是内存 channel，
// 由 PacketTunnel 扩展经 NEPacketTunnelFlow 喂包/取包。
// ReadPacket/WritePacket 都以单个 IP 包为单位（与 TUN fd 语义一致）。
type PacketDevice interface {
	// ReadPacket 阻塞读一个 IP 包写入 buf，返回包长。
	// 设备关闭后返回错误（io.EOF 或 ErrPacketDeviceClosed）。
	ReadPacket(buf []byte) (int, error)
	// WritePacket 写出一个 IP 包。
	WritePacket(pkt []byte) error
	// Close 关闭设备，唤醒阻塞中的 ReadPacket；幂等。
	Close() error
}

// ErrPacketDeviceClosed 是内存包设备关闭后读写返回的错误。
var ErrPacketDeviceClosed = errors.New("包设备已关闭")

// fdPacketDevice 把 TUN fd 包成 PacketDevice（安卓路径，行为与旧代码一致）。
type fdPacketDevice struct {
	f *os.File
}

func (d *fdPacketDevice) ReadPacket(buf []byte) (int, error) { return d.f.Read(buf) }
func (d *fdPacketDevice) WritePacket(pkt []byte) error {
	_, err := d.f.Write(pkt)
	return err
}
func (d *fdPacketDevice) Close() error { return d.f.Close() }

// MemoryPacketDevice 是 iOS 用的内存包设备：
//   - 系统 → 引擎：Swift 侧 packetFlow.readPackets 拿到包后调 InjectPacket；
//     引擎泵在 ReadPacket 里阻塞取包。
//   - 引擎 → 系统：引擎泵调 WritePacket，同步回调 OnPacket，
//     Swift 侧在回调里 packetFlow.writePackets 写回系统。
//
// 注入队列有界：队列满时丢包（与真实 TUN 队列满丢包语义一致，
// TCP 会重传），避免扩展内存被无限队列撑爆（约 50MB 上限）。
type MemoryPacketDevice struct {
	// OnPacket 是引擎写出包时的回调（Swift 侧实现）。
	// 在引擎泵 goroutine 里同步调用，回调应尽快返回。
	OnPacket func(pkt []byte)

	inbound  chan []byte
	done     chan struct{}
	closeOne sync.Once
	dropped  int64 // 队列满丢弃计数（仅诊断，mu 保护）
	mu       sync.Mutex
}

// NewMemoryPacketDevice 建内存包设备；queueSize<=0 时用默认 256 包
// （每包 ≤1280 字节，队列内存上限约 320KB）。
func NewMemoryPacketDevice(queueSize int) *MemoryPacketDevice {
	if queueSize <= 0 {
		queueSize = 256
	}
	return &MemoryPacketDevice{
		inbound: make(chan []byte, queueSize),
		done:    make(chan struct{}),
	}
}

// InjectPacket 把系统来的一个 IP 包喂给引擎。队列满时丢弃并返回 false，
// 设备已关闭返回 false。不阻塞调用方（Swift 的 readPackets 回调）。
func (d *MemoryPacketDevice) InjectPacket(pkt []byte) bool {
	if len(pkt) == 0 {
		return false
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-d.done:
		return false
	default:
	}
	select {
	case d.inbound <- cp:
		return true
	case <-d.done:
		return false
	default:
		d.mu.Lock()
		d.dropped++
		d.mu.Unlock()
		return false
	}
}

// DroppedPackets 返回队列满丢弃的包数（诊断用）。
func (d *MemoryPacketDevice) DroppedPackets() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dropped
}

func (d *MemoryPacketDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-d.inbound:
		if len(pkt) > len(buf) {
			// 超出缓冲的包截断会变成坏包，直接丢弃读下一个。
			return d.ReadPacket(buf)
		}
		return copy(buf, pkt), nil
	case <-d.done:
		return 0, io.EOF
	}
}

func (d *MemoryPacketDevice) WritePacket(pkt []byte) error {
	select {
	case <-d.done:
		return ErrPacketDeviceClosed
	default:
	}
	if d.OnPacket != nil {
		// 复制一份再回调：调用方可能复用底层缓冲（如隧道零拷贝包）。
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		d.OnPacket(cp)
	}
	return nil
}

func (d *MemoryPacketDevice) Close() error {
	d.closeOne.Do(func() { close(d.done) })
	return nil
}
