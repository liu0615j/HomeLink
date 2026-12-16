//go:build android || ios

package androidengine

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"homelink/internal/model"
)

// FullTestEndpoints 端点全测：443 端点测 H3+H2、备选端口只测 H3，
// 并发 8、单次握手 6s，独立隧道测完即关，不断当前连接。
// 引擎已连时取 H3 握手最快 3 条真下载测吞吐按 Mbps 选推荐。
// 自动切换与测后恢复住宅由 engine 编排，本函数只测并返回。
func (b *Backend) FullTestEndpoints(ctx context.Context, acct model.WarpAccount, eps []model.Endpoint, progress func(done, total int, rows []model.EndpointResult)) []model.EndpointResult {
	type task struct {
		ep    model.Endpoint
		proto string
	}
	var tasks []task
	for _, e := range eps {
		tasks = append(tasks, task{e, "H3"})
		if e.Port == 443 {
			tasks = append(tasks, task{e, "H2"})
		}
	}
	eng := b.currentWarp()
	currentName := ""
	if eng != nil {
		currentName = eng.endpoint
	}
	rows := make([]model.EndpointResult, len(tasks))
	for i, t := range tasks {
		rows[i] = model.EndpointResult{
			Name:    model.EndpointName(t.ep, t.proto),
			Note:    "未测",
			Current: model.EndpointName(t.ep, t.proto) == currentName,
		}
	}
	snapshot := func() []model.EndpointResult {
		out := append([]model.EndpointResult(nil), rows...)
		sortEndpointRows(out)
		markRecommended(out)
		return out
	}
	report := func(done int) {
		if progress != nil {
			progress(done, len(tasks), snapshot())
		}
	}

	tlsCfg, err := warpTLSConfig(acct)
	if err != nil {
		for i := range rows {
			rows[i].Note = "无法真测：" + err.Error()
		}
		report(len(tasks))
		return snapshot()
	}

	var mu sync.Mutex
	done := 0
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, t := range tasks {
		wg.Add(1)
		go func(i int, t task) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				rows[i].Note = "已取消"
				done++
				d := done
				mu.Unlock()
				report(d)
				return
			}
			row := rows[i]
			endpoint, err := endpointAddr(t.ep, t.proto == "H2")
			if err != nil {
				row.Note = err.Error()
			} else {
				attemptCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
				start := time.Now()
				cleanup, ipConn, resp, err := connectTunnel(attemptCtx, tlsCfg, endpoint, t.proto == "H2")
				cancel()
				switch {
				case err != nil:
					row.Note = err.Error()
				case resp == nil || resp.StatusCode != 200:
					row.Note = "隧道握手被拒"
				default:
					row.OK = true
					row.DelayMs = int(time.Since(start).Milliseconds())
					row.Note = "握手成功"
				}
				if ipConn != nil {
					ipConn.Close()
				}
				if cleanup != nil {
					cleanup()
				}
			}
			mu.Lock()
			rows[i] = row
			done++
			d := done
			mu.Unlock()
			report(d)
		}(i, t)
	}
	wg.Wait()

	// 引擎已连：H3 握手最快 3 条真下载选优（延迟低≠快）。
	if eng != nil {
		type cand struct {
			idx   int
			delay int
		}
		var cands []cand
		for i, t := range tasks {
			if t.proto == "H3" && rows[i].OK {
				cands = append(cands, cand{i, rows[i].DelayMs})
			}
		}
		sort.Slice(cands, func(i, j int) bool { return cands[i].delay < cands[j].delay })
		if len(cands) > 3 {
			cands = cands[:3]
		}
		bestIdx, bestMbps := -1, 0.0
		for _, c := range cands {
			if ctx.Err() != nil {
				break
			}
			mbps, err := b.measureEndpointThroughput(ctx, acct, tasks[c.idx].ep)
			if err != nil {
				b.log("端点 %s 吞吐测速失败: %v", rows[c.idx].Name, err)
				continue
			}
			rows[c.idx].Note = fmt.Sprintf("握手成功，下载 %.1f Mbps", mbps)
			b.log("端点 %s 真下载 %.1f Mbps", rows[c.idx].Name, mbps)
			if mbps > bestMbps {
				bestMbps, bestIdx = mbps, c.idx
			}
		}
		if bestIdx >= 0 {
			out := snapshot()
			for i := range out {
				out[i].Recommended = out[i].Name == rows[bestIdx].Name
			}
			if progress != nil {
				progress(len(tasks), len(tasks), out)
			}
			return out
		}
	}
	report(len(tasks))
	return snapshot()
}

// sortEndpointRows 排序：当前 > 已测通（延迟升序）> 未测 > 失败。
func sortEndpointRows(rows []model.EndpointResult) {
	rank := func(r model.EndpointResult) int {
		switch {
		case r.Current:
			return 0
		case r.OK:
			return 1
		case r.Note == "未测":
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := rank(rows[i]), rank(rows[j])
		if ri != rj {
			return ri < rj
		}
		return rows[i].DelayMs < rows[j].DelayMs
	})
}

// markRecommended 推荐=已测最快；无已测则当前或第一条。
func markRecommended(rows []model.EndpointResult) {
	best := -1
	for i, r := range rows {
		r.Recommended = false
		rows[i] = r
		if r.OK && (best < 0 || r.DelayMs < rows[best].DelayMs) {
			best = i
		}
	}
	if best < 0 {
		for i, r := range rows {
			if r.Current {
				best = i
				break
			}
		}
	}
	if best < 0 && len(rows) > 0 {
		best = 0
	}
	if best >= 0 {
		rows[best].Recommended = true
	}
}

// measureEndpointThroughput 对候选端点独立建隧道（只 H3，20s 总超时）
// 真下载测吞吐，测完即关，不断当前连接。
func (b *Backend) measureEndpointThroughput(ctx context.Context, acct model.WarpAccount, ep model.Endpoint) (float64, error) {
	eng := b.currentWarp()
	if eng == nil {
		return 0, fmt.Errorf("引擎未连接")
	}
	serverIP, err := b.resolveViaWarp(eng, "speed.cloudflare.com")
	if err != nil {
		return 0, err
	}
	tlsCfg, err := warpTLSConfig(acct)
	if err != nil {
		return 0, err
	}
	endpoint, err := endpointAddr(ep, false)
	if err != nil {
		return 0, err
	}
	totalCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cleanup, ipConn, resp, err := connectTunnel(totalCtx, tlsCfg, endpoint, false)
	if err != nil {
		return 0, err
	}
	defer func() {
		ipConn.Close()
		cleanup()
	}()
	if resp == nil || resp.StatusCode != 200 {
		return 0, fmt.Errorf("隧道握手被拒")
	}
	acctV4, err := netip.ParseAddr(stripPrefix(acct.V4))
	if err != nil {
		return 0, err
	}
	sess, err := newStackSession(acctV4, func(pkt []byte) {
		buf := make([]byte, len(pkt)+1)
		copy(buf[1:], pkt)
		_, _ = ipConn.WritePacketBuffer(buf, 1, len(pkt))
	})
	if err != nil {
		return 0, err
	}
	defer sess.close()
	// 独立隧道全部包直注 netstack（本地端口 53250，不注册分流）。
	go func() {
		for {
			pkt, err := ipConn.ReadPacketZeroCopy()
			if err != nil {
				return
			}
			injectPacket(sess.ep, pkt)
		}
	}()
	return downloadMbps(sess, portSpeedProbe, serverIP, 4*time.Second)
}
