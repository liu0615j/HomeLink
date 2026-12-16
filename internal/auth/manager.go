package auth

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// session 是落盘的登录会话（auth-session.json，0600）。
// 含 token，属于敏感文件：不记录日志，Secrets() 供调用方脱敏。
type session struct {
	Sub                   string     `json:"sub"`
	Email                 string     `json:"email"`
	Status                string     `json:"status"`
	Plan                  string     `json:"plan,omitempty"`
	SubscriptionExpiresAt *time.Time `json:"subscriptionExpiresAt,omitempty"`
	Assertion             string     `json:"assertion,omitempty"`
	AssertionExpiresAt    *time.Time `json:"assertionExpiresAt,omitempty"`
	IDToken               string     `json:"idToken,omitempty"`
	RefreshToken          string     `json:"refreshToken,omitempty"`
	AccessToken           string     `json:"accessToken,omitempty"`
	TokenExpiresAt        *time.Time `json:"tokenExpiresAt,omitempty"`
	LastCheckedAt         *time.Time `json:"lastCheckedAt,omitempty"`
	Offline               bool       `json:"offline,omitempty"`
}

func (s *session) empty() bool {
	return s == nil || (s.Sub == "" && s.Email == "" && s.IDToken == "" && s.RefreshToken == "")
}

func (s *session) clone() *session {
	if s == nil {
		return nil
	}
	v := *s
	v.SubscriptionExpiresAt = cloneTime(s.SubscriptionExpiresAt)
	v.AssertionExpiresAt = cloneTime(s.AssertionExpiresAt)
	v.TokenExpiresAt = cloneTime(s.TokenExpiresAt)
	v.LastCheckedAt = cloneTime(s.LastCheckedAt)
	return &v
}

// Manager 管理本机登录会话与放行判定，供 engine / iosbridge 使用。
// 并发安全；网络请求不持锁，期间若发生登录/退出，旧结果会被丢弃。
type Manager struct {
	dir      string
	cfg      Config
	backend  *BackendClient
	verifier *GoogleVerifier

	readOnly bool // iOS 扩展：只读共享会话文件，Check 结果只留内存不落盘

	mu     sync.Mutex
	sess   *session
	notice string // logged_out 时的补充原因（如登录已失效）
	gen    uint64 // 会话代际，防并发检查覆盖新会话
}

// NewManager 构造 Manager。dir 是数据目录（会话文件放这里）；
// 构造后调用 Load 读入已有会话。
func NewManager(dir string, cfg Config) *Manager {
	cfg = cfg.normalized()
	return &Manager{
		dir:      dir,
		cfg:      cfg,
		backend:  NewBackendClient(cfg),
		verifier: NewGoogleVerifier(cfg),
	}
}

// NewReadOnlyManager 构造只读 Manager（iOS PacketTunnel 扩展用）：
// Load/State/Check 照常，但不写会话文件；登录与退出由主 App 负责。
func NewReadOnlyManager(dir string, cfg Config) *Manager {
	m := NewManager(dir, cfg)
	m.readOnly = true
	return m
}

// Configured 配置是否可用。
func (m *Manager) Configured() bool { return m.cfg.Configured() }

// LoginError 返回现在能否发起谷歌登录的问题（中文）；能登录时 nil。
// Windows 桌面 OAuth 换 token 需要 client secret，缺失时在这里明确报，
// 不让用户在浏览器登完才失败。
func (m *Manager) LoginError() error {
	if err := m.ConfigError(); err != nil {
		return err
	}
	if m.cfg.Platform == PlatformWindows && m.cfg.GoogleClientSecret == "" {
		return errors.New("Windows 版谷歌登录还差发布者配置（缺少客户端密钥），暂时不能登录")
	}
	return nil
}

// ConfigError 配置问题（中文）；可用时 nil。
func (m *Manager) ConfigError() error { return m.cfg.ConfigError() }

func (m *Manager) sessionPath() string {
	return filepath.Join(m.dir, sessionFileName)
}

// Load 读入已有会话。文件不存在或损坏时安全降级为 logged_out
// （返回 nil），不让坏文件把 App 卡死；其它 IO 错误降级并返回错误。
func (m *Manager) Load() error {
	data, err := os.ReadFile(m.sessionPath())
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gen++
	m.notice = ""
	if errors.Is(err, os.ErrNotExist) {
		m.sess = nil
		return nil
	}
	if err != nil {
		m.sess = nil
		return errors.New("读取登录状态失败，请重新登录")
	}
	var sess session
	if err := json.Unmarshal(data, &sess); err != nil || !validStoredStatus(sess.Status) || sess.empty() {
		m.sess = nil
		return nil
	}
	m.sess = &sess
	return nil
}

func validStoredStatus(status string) bool {
	switch status {
	case StatusPending, StatusApproved, StatusDisabled,
		StatusSubscriptionExpired, StatusExpiredOffline:
		return true
	default:
		return false
	}
}

// State 返回当前状态快照。approved 会现算断言与订阅是否过期：
// 断言过期即 expired_offline 不放行，订阅到期即 subscription_expired。
func (m *Manager) State() State {
	m.mu.Lock()
	sess := m.sess.clone()
	notice := m.notice
	m.mu.Unlock()
	return m.deriveState(sess, notice, m.cfg.Now())
}

// Allowed 放行判定：nil 表示可以连接；否则 error 是中文原因。
func (m *Manager) Allowed() error {
	st := m.State()
	if st.Allowed {
		return nil
	}
	if st.Reason != "" {
		return errors.New(st.Reason)
	}
	return errors.New(reasonNotLoggedIn)
}

func (m *Manager) deriveState(sess *session, notice string, now time.Time) State {
	if sess.empty() {
		if err := m.ConfigError(); err != nil {
			return State{Status: StatusUnconfigured, Reason: err.Error()}
		}
		reason := notice
		if reason == "" {
			reason = reasonNotLoggedIn
		}
		return State{Status: StatusLoggedOut, Reason: reason}
	}
	st := State{
		LoggedIn:              true,
		Status:                sess.Status,
		Email:                 sess.Email,
		Plan:                  sess.Plan,
		SubscriptionExpiresAt: cloneTime(sess.SubscriptionExpiresAt),
		AssertionExpiresAt:    cloneTime(sess.AssertionExpiresAt),
		LastCheckedAt:         cloneTime(sess.LastCheckedAt),
		Offline:               sess.Offline,
	}
	switch sess.Status {
	case StatusPending:
		st.Reason = reasonPending
	case StatusDisabled:
		st.Reason = reasonDisabled
	case StatusSubscriptionExpired:
		st.Reason = reasonSubscriptionExpired
	case StatusExpiredOffline:
		st.Reason = reasonExpiredOffline
	case StatusApproved:
		if sess.SubscriptionExpiresAt != nil && !sess.SubscriptionExpiresAt.After(now) {
			st.Status = StatusSubscriptionExpired
			st.Reason = reasonSubscriptionExpired
			break
		}
		claims, err := VerifyAssertion(sess.Assertion, m.cfg.AssertionPublicKey, now)
		if err != nil || claims.Sub != sess.Sub ||
			!strings.EqualFold(claims.Email, sess.Email) {
			// 断言过期/无效：阻止连接，但不误报停用。
			st.Status = StatusExpiredOffline
			if err != nil && err.Error() == reasonSubscriptionExpired {
				st.Status = StatusSubscriptionExpired
				st.Reason = reasonSubscriptionExpired
			} else {
				st.Reason = reasonExpiredOffline
			}
			break
		}
		st.Allowed = true
		st.AssertionExpiresAt = cloneTime(&claims.ExpiresAt)
		if sess.Offline {
			st.Reason = reasonOfflineGrace
		}
	default:
		st.LoggedIn = false
		st.Status = StatusLoggedOut
		st.Reason = reasonNotLoggedIn
	}
	return st
}

// Secrets 返回需要从日志中脱敏的字符串：client secret 与会话 token/断言。
func (m *Manager) Secrets() []string {
	m.mu.Lock()
	sess := m.sess.clone()
	m.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(m.cfg.GoogleClientSecret)
	if sess != nil {
		add(sess.IDToken)
		add(sess.RefreshToken)
		add(sess.AccessToken)
		add(sess.Assertion)
	}
	return out
}

// Logout 清除本机会话（内存 + 文件）。
func (m *Manager) Logout() error {
	if m.readOnly {
		return errors.New("只读会话不能退出登录")
	}
	m.mu.Lock()
	m.sess = nil
	m.notice = ""
	m.gen++
	m.mu.Unlock()
	if err := os.Remove(m.sessionPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("清除登录状态失败")
	}
	return nil
}

// LoginWithCode 授权码换 token 后登录（ExchangeCode + LoginWithTokens）。
func (m *Manager) LoginWithCode(ctx context.Context, code, redirectURI, verifier, nonce string) (State, error) {
	tokens, err := m.ExchangeCode(ctx, code, redirectURI, verifier)
	if err != nil {
		return m.State(), err
	}
	return m.LoginWithTokens(ctx, tokens, nonce)
}

// LoginWithTokens 用谷歌 token 登录：先本机验 ID token（签名/aud/nonce 等），
// 再交后台判定。pending / disabled / subscription_expired 是状态不是错误，
// 会保存会话以便之后 Check；approved 须断言验签通过才保存放行。
// 后台不可达或 token 无效时不保存，返回错误，旧会话不受影响。
func (m *Manager) LoginWithTokens(ctx context.Context, tokens Tokens, nonce string) (State, error) {
	if err := m.ConfigError(); err != nil {
		return m.State(), err
	}
	if strings.TrimSpace(tokens.IDToken) == "" {
		return m.State(), errors.New(reasonLoginExpired)
	}
	claims, err := m.verifier.Verify(ctx, tokens.IDToken, nonce)
	if err != nil {
		return m.State(), err
	}
	resp, err := m.backend.Session(ctx, tokens.IDToken)
	if err != nil {
		return m.State(), err // 已带阶段（联系后台）
	}
	if resp.HTTPStatus == 401 {
		return m.State(), errors.New(reasonLoginExpired)
	}
	now := m.cfg.Now()
	sess := &session{
		Sub:          claims.Sub,
		Email:        claims.Email,
		IDToken:      tokens.IDToken,
		RefreshToken: tokens.RefreshToken,
		AccessToken:  tokens.AccessToken,
		Offline:      false,
	}
	if !tokens.ExpiresAt.IsZero() {
		sess.TokenExpiresAt = cloneTime(&tokens.ExpiresAt)
	} else {
		sess.TokenExpiresAt = cloneTime(&claims.ExpiresAt)
	}
	// 同账号重登没拿到新 refresh token 时保留旧的。
	if sess.RefreshToken == "" {
		m.mu.Lock()
		if m.sess != nil && m.sess.Sub == claims.Sub {
			sess.RefreshToken = m.sess.RefreshToken
		}
		m.mu.Unlock()
	}
	if err := m.applyResponse(sess, resp, claims.Sub, claims.Email, now); err != nil {
		return m.State(), err
	}
	return m.commit(sess, "")
}

// Check 向后台重新确认账号状态：
//   - 优先用未过期 ID token，否则用 refresh token 换新；
//   - pending / disabled / subscription_expired 立即不放行（清断言）；
//   - 后台不可达且断言有效：offline 放行；断言过期：expired_offline
//     阻止连接但不误报停用；此前 pending/disabled 则保持原状态；
//   - ID token 被后台拒绝且刷新也失败：登录失效，清除会话。
//
// 状态能确定时 error 为 nil（包括 pending/disabled/离线宽限），
// 调用方看 State.Allowed / State.Reason 即可。
func (m *Manager) Check(ctx context.Context) (State, error) {
	if err := m.ConfigError(); err != nil {
		return m.State(), err
	}
	m.mu.Lock()
	working := m.sess.clone()
	gen := m.gen
	m.mu.Unlock()
	if working.empty() {
		return m.State(), ErrNotLoggedIn
	}
	now := m.cfg.Now()

	idToken := ""
	if exp := parseTokenExpiry(working.IDToken); working.IDToken != "" && exp.After(now.Add(30*time.Second)) {
		idToken = working.IDToken
	}
	refreshed := false
	if idToken == "" && working.RefreshToken != "" {
		tokens, err := m.RefreshTokens(ctx, working.RefreshToken)
		if err != nil {
			return m.commitIfCurrent(gen, offlineGrace(working, m, now), "")
		}
		mergeTokens(working, tokens)
		idToken = tokens.IDToken
		refreshed = true
	}
	if idToken == "" {
		return m.commitIfCurrent(gen, offlineGrace(working, m, now), "")
	}

	resp, err := m.backend.Session(ctx, idToken)
	if err != nil {
		return m.commitIfCurrent(gen, offlineGrace(working, m, now), "")
	}
	if resp.HTTPStatus == 401 && !refreshed && working.RefreshToken != "" {
		tokens, refreshErr := m.RefreshTokens(ctx, working.RefreshToken)
		if refreshErr != nil {
			// 后台明确拒绝且刷新也失败：登录真失效，清除会话。
			return m.clearIfCurrent(gen, reasonLoginExpired)
		}
		mergeTokens(working, tokens)
		resp, err = m.backend.Session(ctx, tokens.IDToken)
		if err != nil {
			return m.commitIfCurrent(gen, offlineGrace(working, m, now), "")
		}
	}
	if resp.HTTPStatus == 401 {
		return m.clearIfCurrent(gen, reasonLoginExpired)
	}
	if err := m.applyResponse(working, resp, working.Sub, working.Email, now); err != nil {
		// 后台说 approved 但断言对不上/验不过：不采信这次结果，
		// 保留旧会话（旧断言未过期仍可放行），把错误报给调用方。
		if errors.Is(err, errUnknownBackendStatus) {
			return m.commitIfCurrent(gen, offlineGrace(working, m, now), "")
		}
		return m.State(), err
	}
	return m.commitIfCurrent(gen, working, "")
}

var errUnknownBackendStatus = errors.New("后台返回了无法识别的账号状态")

// applyResponse 把后台判定写入 sess。approved 必须带可验签断言且
// sub/email 与本机身份一致；pending/disabled/订阅过期清断言立即不放行。
func (m *Manager) applyResponse(sess *session, resp SessionResponse, sub, email string, now time.Time) error {
	switch resp.Status {
	case StatusPending, StatusDisabled, StatusSubscriptionExpired:
		sess.Status = resp.Status
		sess.Assertion = ""
		sess.AssertionExpiresAt = nil
	case StatusApproved:
		claims, err := VerifyAssertion(resp.Assertion, m.cfg.AssertionPublicKey, now)
		if err != nil {
			return err
		}
		if (sub != "" && claims.Sub != sub) ||
			(email != "" && !strings.EqualFold(claims.Email, email)) ||
			(resp.Email != "" && !strings.EqualFold(resp.Email, claims.Email)) {
			return errors.New(reasonInvalidAssertion)
		}
		sess.Sub = claims.Sub
		sess.Email = claims.Email
		sess.Status = StatusApproved
		sess.Assertion = resp.Assertion
		sess.AssertionExpiresAt = cloneTime(&claims.ExpiresAt)
		if resp.Plan != "" {
			sess.Plan = resp.Plan
		} else {
			sess.Plan = claims.Plan
		}
		if resp.SubscriptionExpiresAt != nil {
			sess.SubscriptionExpiresAt = cloneTime(resp.SubscriptionExpiresAt)
		} else {
			sess.SubscriptionExpiresAt = cloneTime(claims.SubscriptionExpiresAt)
		}
	default:
		return errUnknownBackendStatus
	}
	if resp.Status != StatusApproved {
		if resp.Email != "" {
			sess.Email = resp.Email
		}
		sess.Plan = resp.Plan
		sess.SubscriptionExpiresAt = cloneTime(resp.SubscriptionExpiresAt)
	}
	sess.Offline = false
	sess.LastCheckedAt = cloneTime(&now)
	return nil
}

// offlineGrace 后台不可达（或 token 换新失败）时的降级判定。
func offlineGrace(sess *session, m *Manager, now time.Time) *session {
	sess.Offline = true
	switch sess.Status {
	case StatusPending, StatusDisabled, StatusSubscriptionExpired:
		// 保持原状态，不误报、不放行。
	case StatusApproved, StatusExpiredOffline:
		if sess.SubscriptionExpiresAt != nil && !sess.SubscriptionExpiresAt.After(now) {
			sess.Status = StatusSubscriptionExpired
			break
		}
		claims, err := VerifyAssertion(sess.Assertion, m.cfg.AssertionPublicKey, now)
		if err == nil && claims.Sub == sess.Sub &&
			strings.EqualFold(claims.Email, sess.Email) {
			sess.Status = StatusApproved // 断言有效，离线放行
		} else if err != nil && err.Error() == reasonSubscriptionExpired {
			sess.Status = StatusSubscriptionExpired
		} else {
			sess.Status = StatusExpiredOffline // 断言过期且联系不上后台
		}
	}
	return sess
}

func mergeTokens(sess *session, tokens Tokens) {
	if tokens.IDToken != "" {
		sess.IDToken = tokens.IDToken
	}
	if tokens.RefreshToken != "" {
		sess.RefreshToken = tokens.RefreshToken
	}
	if tokens.AccessToken != "" {
		sess.AccessToken = tokens.AccessToken
	}
	if !tokens.ExpiresAt.IsZero() {
		sess.TokenExpiresAt = cloneTime(&tokens.ExpiresAt)
	} else if exp := parseTokenExpiry(tokens.IDToken); !exp.IsZero() {
		sess.TokenExpiresAt = cloneTime(&exp)
	}
}

// commit 保存新会话（登录用，无代际检查）。
func (m *Manager) commit(sess *session, notice string) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gen++
	return m.commitLocked(sess, notice)
}

// commitIfCurrent 仅当会话代际未变（期间没登录/退出）时保存检查结果。
func (m *Manager) commitIfCurrent(gen uint64, sess *session, notice string) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gen != m.gen {
		return m.deriveState(m.sess.clone(), m.notice, m.cfg.Now()), nil
	}
	return m.commitLocked(sess, notice)
}

func (m *Manager) clearIfCurrent(gen uint64, notice string) (State, error) {
	m.mu.Lock()
	if gen != m.gen {
		st := m.deriveState(m.sess.clone(), m.notice, m.cfg.Now())
		m.mu.Unlock()
		return st, nil
	}
	m.sess = nil
	m.notice = notice
	m.gen++
	st := m.deriveState(nil, notice, m.cfg.Now())
	m.mu.Unlock()
	if m.readOnly {
		return st, nil
	}
	if err := os.Remove(m.sessionPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return st, errors.New("清除登录状态失败")
	}
	return st, nil
}

// commitLocked 调用方须持锁。内存先更新，落盘失败返回错误但状态已生效。
func (m *Manager) commitLocked(sess *session, notice string) (State, error) {
	m.sess = sess.clone()
	m.notice = notice
	st := m.deriveState(m.sess.clone(), notice, m.cfg.Now())
	if err := m.saveLocked(sess); err != nil {
		return st, err
	}
	return st, nil
}

// saveLocked 原子写会话文件：同目录临时文件 0600 + rename。
func (m *Manager) saveLocked(sess *session) error {
	if m.readOnly {
		return nil // 扩展只读共享文件，状态只留内存
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return errors.New("保存登录状态失败")
	}
	data, err := json.Marshal(sess)
	if err != nil {
		return errors.New("保存登录状态失败")
	}
	tmp, err := os.CreateTemp(m.dir, ".auth-session-*.tmp")
	if err != nil {
		return errors.New("保存登录状态失败")
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename 成功后该路径已不存在，忽略错误
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return errors.New("保存登录状态失败")
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return errors.New("保存登录状态失败")
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return errors.New("保存登录状态失败")
	}
	if err := tmp.Close(); err != nil {
		return errors.New("保存登录状态失败")
	}
	if err := os.Rename(tmpName, m.sessionPath()); err != nil {
		return errors.New("保存登录状态失败")
	}
	_ = os.Chmod(m.sessionPath(), 0o600)
	return nil
}
