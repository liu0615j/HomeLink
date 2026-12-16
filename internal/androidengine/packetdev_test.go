package androidengine

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

func TestMemoryPacketDeviceReadWrite(t *testing.T) {
	dev := NewMemoryPacketDevice(4)
	var written [][]byte
	dev.OnPacket = func(pkt []byte) { written = append(written, pkt) }

	// 系统 → 引擎
	if !dev.InjectPacket([]byte{0x45, 0x00, 0x01}) {
		t.Fatal("InjectPacket 应成功")
	}
	buf := make([]byte, 1280)
	n, err := dev.ReadPacket(buf)
	if err != nil || n != 3 || !bytes.Equal(buf[:n], []byte{0x45, 0x00, 0x01}) {
		t.Fatalf("ReadPacket = %d, %v, %v", n, err, buf[:n])
	}

	// 引擎 → 系统（回调收到副本，改原缓冲不影响已回调的包）
	out := []byte{0x45, 0x00, 0x02}
	if err := dev.WritePacket(out); err != nil {
		t.Fatal(err)
	}
	out[2] = 0xFF
	if len(written) != 1 || written[0][2] != 0x02 {
		t.Fatalf("OnPacket 收到 %v", written)
	}

	// 空包不注入
	if dev.InjectPacket(nil) {
		t.Fatal("空包不应注入成功")
	}
}

func TestMemoryPacketDeviceQueueFullDrops(t *testing.T) {
	dev := NewMemoryPacketDevice(2)
	if !dev.InjectPacket([]byte{1}) || !dev.InjectPacket([]byte{2}) {
		t.Fatal("队列未满时应注入成功")
	}
	if dev.InjectPacket([]byte{3}) {
		t.Fatal("队列满时应丢弃")
	}
	if dev.DroppedPackets() != 1 {
		t.Fatalf("DroppedPackets = %d, want 1", dev.DroppedPackets())
	}
}

func TestMemoryPacketDeviceCloseWakesReader(t *testing.T) {
	dev := NewMemoryPacketDevice(1)
	done := make(chan error, 1)
	go func() {
		_, err := dev.ReadPacket(make([]byte, 1280))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("关闭后 ReadPacket err = %v, want EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close 未唤醒阻塞的 ReadPacket")
	}
	// 关闭后读写/注入都拒绝，Close 幂等
	if err := dev.WritePacket([]byte{1}); !errors.Is(err, ErrPacketDeviceClosed) {
		t.Fatalf("关闭后 WritePacket err = %v", err)
	}
	if dev.InjectPacket([]byte{1}) {
		t.Fatal("关闭后不应注入成功")
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
}
