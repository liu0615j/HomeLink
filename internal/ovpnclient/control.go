package ovpnclient

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// OpenVPN 包 opcode（首字节高 5 位，低 3 位为 key_id）。
const (
	opHardResetClientV1 = 1
	opHardResetServerV1 = 2
	opSoftResetV1       = 3
	opControlV1         = 4
	opAckV1             = 5
	opDataV1            = 6
	opHardResetClientV2 = 7
	opHardResetServerV2 = 8
	opDataV2            = 9
)

// ctrlPacket 是控制通道包（hard reset / control / ack）的解码形式。
//
// 线格式：opcode|key_id(1) || session_id(8) || ack 数组
// （count(1) || ack packet-id...(count*4) || remote session_id(8)，
// count>0 时才有 remote session_id）|| packet_id(4，ack 包无）|| payload。
type ctrlPacket struct {
	opcode          byte
	keyID           byte
	sessionID       [8]byte
	acks            []uint32
	remoteSessionID [8]byte
	hasRemoteSID    bool
	packetID        uint32
	hasPacketID     bool
	payload         []byte
}

func (p *ctrlPacket) encode() []byte {
	out := make([]byte, 0, 1+8+1+len(p.acks)*4+8+4+len(p.payload))
	out = append(out, p.opcode<<3|(p.keyID&0x07))
	out = append(out, p.sessionID[:]...)
	out = append(out, byte(len(p.acks)))
	var tmp [4]byte
	for _, id := range p.acks {
		binary.BigEndian.PutUint32(tmp[:], id)
		out = append(out, tmp[:]...)
	}
	if len(p.acks) > 0 {
		out = append(out, p.remoteSessionID[:]...)
	}
	if p.hasPacketID {
		binary.BigEndian.PutUint32(tmp[:], p.packetID)
		out = append(out, tmp[:]...)
	}
	out = append(out, p.payload...)
	return out
}

func decodeCtrlPacket(b []byte) (*ctrlPacket, error) {
	if len(b) < 1+8+1 {
		return nil, errors.New("控制包过短")
	}
	p := &ctrlPacket{opcode: b[0] >> 3, keyID: b[0] & 0x07}
	copy(p.sessionID[:], b[1:9])
	rest := b[9:]
	nAck := int(rest[0])
	rest = rest[1:]
	if len(rest) < nAck*4 {
		return nil, errors.New("控制包 ack 数组不完整")
	}
	for i := 0; i < nAck; i++ {
		p.acks = append(p.acks, binary.BigEndian.Uint32(rest[i*4:]))
	}
	rest = rest[nAck*4:]
	if nAck > 0 {
		if len(rest) < 8 {
			return nil, errors.New("控制包缺少 remote session id")
		}
		copy(p.remoteSessionID[:], rest[:8])
		p.hasRemoteSID = true
		rest = rest[8:]
	}
	if p.opcode == opAckV1 {
		if len(rest) != 0 {
			// 容忍尾部填充，忽略。
			_ = rest
		}
		return p, nil
	}
	if len(rest) < 4 {
		return nil, errors.New("控制包缺少 packet id")
	}
	p.packetID = binary.BigEndian.Uint32(rest[:4])
	p.hasPacketID = true
	p.payload = append([]byte(nil), rest[4:]...)
	return p, nil
}

func isControlOpcode(op byte) bool {
	switch op {
	case opHardResetClientV1, opHardResetServerV1, opSoftResetV1,
		opControlV1, opAckV1, opHardResetClientV2, opHardResetServerV2:
		return true
	}
	return false
}

var errSessionClosed = fmt.Errorf("OpenVPN 会话已关闭")
