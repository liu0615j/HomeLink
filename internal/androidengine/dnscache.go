package androidengine

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// dnsCache 是本地 DNS 应答缓存：键 qname|qtype，TTL 取应答最小 TTL
// 并夹在 30–600s，容量 512 条淘汰最早过期。
type dnsCache struct {
	mu      sync.Mutex
	entries map[string]*dnsEntry
	hits    int64
	misses  int64
}

type dnsEntry struct {
	qname   string
	resp    []byte // 完整 DNS 应答报文
	expires time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{entries: make(map[string]*dnsEntry)}
}

// dnsQuestion 解析 DNS 报文首个问题，返回 qname、qtype、问题段结束偏移。
func dnsQuestion(msg []byte) (string, uint16, int, bool) {
	if len(msg) < 12 {
		return "", 0, 0, false
	}
	if binary.BigEndian.Uint16(msg[4:]) == 0 { // qdcount
		return "", 0, 0, false
	}
	name, off, ok := dnsName(msg, 12)
	if !ok || off+4 > len(msg) {
		return "", 0, 0, false
	}
	return name, binary.BigEndian.Uint16(msg[off:]), off + 4, true
}

func dnsName(msg []byte, off int) (string, int, bool) {
	var labels []string
	jumped := false
	end := 0
	for {
		if off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if !jumped {
				end = off
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, false
			}
			if !jumped {
				end = off + 2
			}
			jumped = true
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			continue
		}
		off++
		if off+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return strings.Join(labels, "."), end, true
}

// dnsMinTTL 扫描应答 RR 取最小 TTL；无 RR 时返回 0。
func dnsMinTTL(msg []byte) uint32 {
	_, _, off, ok := dnsQuestion(msg)
	if !ok {
		return 0
	}
	counts := int(binary.BigEndian.Uint16(msg[6:])) +
		int(binary.BigEndian.Uint16(msg[8:])) +
		int(binary.BigEndian.Uint16(msg[10:]))
	var minTTL uint32
	for i := 0; i < counts; i++ {
		_, next, ok := dnsName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		ttl := binary.BigEndian.Uint32(msg[next+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		if minTTL == 0 || ttl < minTTL {
			minTTL = ttl
		}
		off = next + 10 + rdlen
		if off > len(msg) {
			break
		}
	}
	return minTTL
}

// storeDNS 存入一条 DNS 应答报文。
func (c *dnsCache) storeDNS(resp []byte) {
	qname, qtype, _, ok := dnsQuestion(resp)
	if !ok || len(resp) < 12 || resp[2]&0x80 == 0 {
		return // 不是应答
	}
	ttl := time.Duration(dnsMinTTL(resp)) * time.Second
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if ttl > 600*time.Second {
		ttl = 600 * time.Second
	}
	key := fmt.Sprintf("%s|%d", strings.ToLower(qname), qtype)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= 512 {
		var oldestKey string
		var oldest time.Time
		for k, e := range c.entries {
			if oldestKey == "" || e.expires.Before(oldest) {
				oldestKey, oldest = k, e.expires
			}
		}
		delete(c.entries, oldestKey)
	}
	c.entries[key] = &dnsEntry{
		qname:   qname,
		resp:    append([]byte(nil), resp...),
		expires: time.Now().Add(ttl),
	}
}

// lookupReply 对出站 DNS 查询包查缓存，命中则构造回包（交换地址端口、
// 改事务 ID、重算校验和）直接写回 TUN。
func (c *dnsCache) lookupReply(queryPkt []byte) ([]byte, bool) {
	info, ok := parsePkt(queryPkt)
	if !ok || info.version != 4 || info.proto != 17 || info.dstPort != 53 {
		return nil, false
	}
	ihl := int(queryPkt[0]&0x0F) * 4
	if len(queryPkt) < ihl+8 {
		return nil, false
	}
	query := queryPkt[ihl+8:]
	qname, qtype, _, ok := dnsQuestion(query)
	if !ok {
		return nil, false
	}
	key := fmt.Sprintf("%s|%d", strings.ToLower(qname), qtype)
	c.mu.Lock()
	e, hit := c.entries[key]
	if hit && time.Now().After(e.expires) {
		delete(c.entries, key)
		hit = false
	}
	if hit {
		c.hits++
	} else {
		c.misses++
	}
	c.mu.Unlock()
	if !hit {
		return nil, false
	}
	resp := append([]byte(nil), e.resp...)
	if len(resp) >= 2 && len(query) >= 2 {
		copy(resp[:2], query[:2]) // 事务 ID 对齐查询
	}
	return buildUDPPacket(info.dstIP, info.srcIP, 53, info.srcPort, resp), true
}

// storeFromPacket 从回程 IP 包（源端口 53）提取 DNS 应答存入缓存。
func (c *dnsCache) storeFromPacket(pkt []byte) {
	info, ok := parsePkt(pkt)
	if !ok || info.version != 4 || info.proto != 17 || info.srcPort != 53 {
		return
	}
	ihl := int(pkt[0]&0x0F) * 4
	total := info.totalLen
	if total <= 0 || total > len(pkt) {
		total = len(pkt)
	}
	if total < ihl+8 {
		return
	}
	c.storeDNS(pkt[ihl+8 : total])
}

// expiringSoon 返回 60s 内将过期的域名（预取刷新用）。
func (c *dnsCache) expiringSoon() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	var out []string
	for _, e := range c.entries {
		if e.expires.Sub(now) < 60*time.Second {
			out = append(out, e.qname)
		}
	}
	return out
}

func (c *dnsCache) stats() (hits, misses int64, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, len(c.entries)
}

// buildUDPPacket 构造一个 IPv4/UDP 包。
func buildUDPPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(total))
	pkt[8] = 64 // TTL
	pkt[9] = 17
	s4, d4 := src.As4(), dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:], srcPort)
	binary.BigEndian.PutUint16(pkt[22:], dstPort)
	binary.BigEndian.PutUint16(pkt[24:], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	fixIPv4Checksums(pkt)
	return pkt
}

// buildDNSQuery 构造 A 记录查询报文。
func buildDNSQuery(id uint16, qname string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)      // qdcount
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1) // A / IN
	return msg
}

// parseDNSAnswersA 提取应答中的 A 记录。
func parseDNSAnswersA(msg []byte) []netip.Addr {
	_, _, off, ok := dnsQuestion(msg)
	if !ok {
		return nil
	}
	ancount := int(binary.BigEndian.Uint16(msg[6:]))
	var out []netip.Addr
	for i := 0; i < ancount; i++ {
		_, next, ok := dnsName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next:])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		rdata := next + 10
		if rdata+rdlen > len(msg) {
			break
		}
		if rtype == 1 && rdlen == 4 {
			out = append(out, netip.AddrFrom4([4]byte(msg[rdata:rdata+4])))
		}
		off = rdata + rdlen
	}
	return out
}

// classifyHomeError 把家宽拨号错误归类成人话原因。
func classifyHomeError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "AUTH_FAILED") || strings.Contains(s, "认证失败"):
		return "认证被拒（AUTH_FAILED）"
	case strings.Contains(s, "context deadline exceeded") || strings.Contains(s, "超时") ||
		strings.Contains(s, "i/o timeout"):
		return "拨号超时"
	case strings.Contains(s, "context canceled") || strings.Contains(s, "已取消"):
		return "已取消"
	case strings.Contains(s, "connection refused") || strings.Contains(s, "拒绝"):
		return "连接被拒"
	case strings.Contains(s, "TLS") || strings.Contains(s, "tls"):
		return "TLS 握手失败"
	case strings.Contains(s, "cipher") || strings.Contains(s, "auth "):
		return "cipher/auth 不支持"
	case strings.Contains(s, "PUSH") || strings.Contains(s, "ifconfig"):
		return "PUSH 未下发地址"
	default:
		return s
	}
}
