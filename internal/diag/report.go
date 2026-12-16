package diag

import (
	"regexp"
	"sort"
	"strings"
	"time"
)

// Redact 两层脱敏：先逐字删除已知秘密（长度>=8），再用通用模式兜底。
func Redact(text string, secrets []string) string {
	out := text
	// 长秘密先删，避免短秘密截断长秘密后残留。
	sorted := append([]string(nil), secrets...)
	sort.Slice(sorted, func(i, j int) bool { return len(sorted[i]) > len(sorted[j]) })
	for _, s := range sorted {
		if len(s) >= 8 {
			out = strings.ReplaceAll(out, s, "[已脱敏]")
		}
	}
	for _, rule := range redactRules {
		out = rule.re.ReplaceAllString(out, rule.repl)
	}
	return out
}

type redactRule struct {
	re   *regexp.Regexp
	repl string
}

var redactRules = []redactRule{
	{regexp.MustCompile(`(?s)-----BEGIN [^-]*-----.*?-----END [^-]*-----`), "[PEM 已脱敏]"},
	{regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._~+/=-]+`), "Bearer [已脱敏]"},
	{regexp.MustCompile(`(?i)("(?:private_?key|client_?secret|secret|token|id_?token|refresh_?token|access_?token|assertion|code_?verifier|password|uuid)"\s*:\s*")[^"]*(")`), "${1}[已脱敏]${2}"},
	{regexp.MustCompile(`(?i)\b(?:id_token|refresh_token|access_token|client_secret|code_verifier)=[^&\s"']+`), "[已脱敏]"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[JWT 已脱敏]"},
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@`), "${1}[已脱敏]@"},
	{regexp.MustCompile(`(?i)([?&](?:token|key|secret|uuid|password)=)[^&\s"']+`), "${1}[已脱敏]"},
	{regexp.MustCompile(`[A-Za-z0-9+/]{60,}={0,2}`), "[长串已脱敏]"},
}

// ReportInput 是 BUG 报告的填充数据，由 engine 组装。
type ReportInput struct {
	Version      string
	Platform     string
	FirstRun     bool
	AccountCount int
	AccountName  string
	KeyTail      string
	TakeoverMode string
	RouteMode    string
	ZeroLog      bool
	IsAdmin      bool
	RegStatus    string
	EndpointInfo string
	LogTail      string   // 最近日志（尾 60 行）
	ProbeDiag    []string // 节点/探活失败原因
	StatusJSON   string   // 连接状态摘要 JSON（已精简排名）
	RankTotal    int      // 端点排名总条数（精简说明用）
	Partial      bool     // 超时部分报告
	Secrets      []string
}

// BuildReport 生成脱敏后的 BUG 报告文本，日志优先防截断。
func BuildReport(in ReportInput) string {
	var b strings.Builder
	b.WriteString("家链 HomeLink BUG 报告\n")
	b.WriteString("生成时间：" + time.Now().Format("2006-01-02 15:04:05") + "\n")
	b.WriteString("版本：" + in.Version + "  平台：" + in.Platform + "\n")
	if in.Partial {
		b.WriteString("（生成超时，以下为部分报告）\n")
	}
	if !in.Partial {
		b.WriteString("\n[环境]\n")
		b.WriteString("首次状态：" + boolCN(in.FirstRun) + "  账户数：" + itoa(in.AccountCount) + "\n")
		if in.AccountName != "" {
			b.WriteString("当前账户：" + in.AccountName + "  密钥尾号：" + in.KeyTail + "\n")
		}
		b.WriteString("接管模式：" + in.TakeoverMode + "  分流：" + in.RouteMode +
			"  零日志：" + boolCN(in.ZeroLog) + "  管理员：" + boolCN(in.IsAdmin) + "\n")
		b.WriteString("注册状态：" + in.RegStatus + "\n")
		b.WriteString("端点池：" + in.EndpointInfo + "\n")
	}
	b.WriteString("\n[最近日志]\n")
	if strings.TrimSpace(in.LogTail) == "" {
		b.WriteString("（无）\n")
	} else {
		b.WriteString(in.LogTail + "\n")
	}
	if len(in.ProbeDiag) > 0 {
		b.WriteString("\n[探活诊断]\n")
		for _, d := range in.ProbeDiag {
			b.WriteString(d + "\n")
		}
	}
	if in.StatusJSON != "" {
		b.WriteString("\n[连接状态]\n" + in.StatusJSON + "\n")
		if in.RankTotal > 10 {
			b.WriteString("（端点排名仅列前 10 条，共 " + itoa(in.RankTotal) + " 条）\n")
		}
	}
	b.WriteString("\n[脱敏说明] 报告已删除账户密钥、谷歌登录 token、订阅链接与控制密钥，并对疑似秘密做模式兜底脱敏；发送前请仍自行检查一遍。\n")
	return Redact(b.String(), in.Secrets)
}

func boolCN(v bool) string {
	if v {
		return "是"
	}
	return "否"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
