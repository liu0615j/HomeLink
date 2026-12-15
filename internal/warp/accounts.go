// Package warp 管理 WARP MASQUE 账户与端点池：两步注册、多账户
// 存储与导入导出归一化、端点订阅拉取/缓存/快照/候选规划。
package warp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"homelink/internal/model"
)

const (
	accountsFile = "warp-accounts.json"
	legacyFile   = "masque.json"
)

// AccountStore 是多账户存储。每次保存走临时文件+原子改名，并把
// 当前账户同步写回旧版单账户文件兼容旧路径；删光则删旧文件。
type AccountStore struct {
	mu        sync.Mutex
	dir       string
	currentID string
	accounts  []model.AccountEntry
}

type accountsDoc struct {
	CurrentID string               `json:"currentId"`
	Accounts  []model.AccountEntry `json:"accounts"`
}

// OpenAccountStore 打开（或初始化）dir 下的账户存储。多账户文件
// 不存在而旧 masque.json 存在时，迁移为「默认账户」，创建时间
// 取旧文件修改时间。
func OpenAccountStore(dir string) (*AccountStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &AccountStore{dir: dir}
	data, err := os.ReadFile(filepath.Join(dir, accountsFile))
	if err == nil {
		var doc accountsDoc
		if jerr := json.Unmarshal(data, &doc); jerr != nil {
			return nil, fmt.Errorf("账户文件损坏: %w", jerr)
		}
		s.currentID = doc.CurrentID
		s.accounts = doc.Accounts
		if s.currentID == "" && len(s.accounts) > 0 {
			s.currentID = s.accounts[0].ID
		}
		return s, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	// 迁移旧版单账户。
	legacyPath := filepath.Join(dir, legacyFile)
	legacy, lerr := os.ReadFile(legacyPath)
	if lerr == nil {
		var acct model.WarpAccount
		if json.Unmarshal(legacy, &acct) == nil && acct.PrivateKey != "" {
			created := time.Now()
			if fi, serr := os.Stat(legacyPath); serr == nil {
				created = fi.ModTime()
			}
			entry := model.AccountEntry{
				ID:        newAccountID(),
				Name:      "默认账户",
				CreatedAt: created,
				Account:   acct,
			}
			s.accounts = []model.AccountEntry{entry}
			s.currentID = entry.ID
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func newAccountID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// List 返回全部账户副本（按加入顺序）。
func (s *AccountStore) List() []model.AccountEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.AccountEntry(nil), s.accounts...)
}

// Current 返回当前账户；无账户时 ok=false。
func (s *AccountStore) Current() (model.AccountEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.accounts {
		if a.ID == s.currentID {
			return a, true
		}
	}
	if len(s.accounts) > 0 {
		return s.accounts[0], true
	}
	return model.AccountEntry{}, false
}

// FirstRun 无任何账户即首次运行。
func (s *AccountStore) FirstRun() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.accounts) == 0
}

// Add 加入新账户；空名自动命名「账户 N」。
func (s *AccountStore) Add(name string, acct model.WarpAccount, makeCurrent bool) (model.AccountEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" {
		name = fmt.Sprintf("账户 %d", len(s.accounts)+1)
	}
	entry := model.AccountEntry{
		ID:        newAccountID(),
		Name:      name,
		CreatedAt: time.Now(),
		Account:   acct,
	}
	s.accounts = append(s.accounts, entry)
	if makeCurrent || s.currentID == "" {
		s.currentID = entry.ID
	}
	if err := s.saveLocked(); err != nil {
		return model.AccountEntry{}, err
	}
	return entry, nil
}

// Switch 把指定账户设为当前。
func (s *AccountStore) Switch(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.findLocked(id) < 0 {
		return fmt.Errorf("账户不存在")
	}
	s.currentID = id
	return s.saveLocked()
}

// Rename 修改账户名，空名报错。
func (s *AccountStore) Rename(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("账户名不能为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.findLocked(id)
	if i < 0 {
		return fmt.Errorf("账户不存在")
	}
	s.accounts[i].Name = name
	return s.saveLocked()
}

// Delete 删除账户；删当前则切到列表第一个，删光回到未注册状态。
func (s *AccountStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.findLocked(id)
	if i < 0 {
		return fmt.Errorf("账户不存在")
	}
	s.accounts = append(s.accounts[:i], s.accounts[i+1:]...)
	if s.currentID == id {
		s.currentID = ""
		if len(s.accounts) > 0 {
			s.currentID = s.accounts[0].ID
		}
	}
	return s.saveLocked()
}

func (s *AccountStore) findLocked(id string) int {
	for i, a := range s.accounts {
		if a.ID == id {
			return i
		}
	}
	return -1
}

// saveLocked 原子写入多账户文件，并同步当前账户到旧文件
// （无账户则删除旧文件）。调用方须持锁（Open 阶段除外）。
func (s *AccountStore) saveLocked() error {
	doc := accountsDoc{CurrentID: s.currentID, Accounts: s.accounts}
	if doc.Accounts == nil {
		doc.Accounts = []model.AccountEntry{}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.dir, accountsFile), data, 0o600); err != nil {
		return err
	}
	legacyPath := filepath.Join(s.dir, legacyFile)
	for _, a := range s.accounts {
		if a.ID == s.currentID {
			legacy, err := json.MarshalIndent(a.Account, "", "  ")
			if err != nil {
				return err
			}
			return writeFileAtomic(legacyPath, legacy, 0o600)
		}
	}
	_ = os.Remove(legacyPath)
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ExportJSON 导出单账户（all=false，按 id；id 为空取当前）或全部
// 账户。字段名双写兼容 usque/masque 工具。返回建议文件名与内容。
func (s *AccountStore) ExportJSON(id string, all bool) (filename string, data []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.accounts) == 0 {
		return "", nil, fmt.Errorf("暂无账户可导出")
	}
	date := time.Now().Format("20060102")
	if all {
		list := make([]map[string]any, 0, len(s.accounts))
		for _, a := range s.accounts {
			list = append(list, exportEntry(a))
		}
		doc := map[string]any{
			"type":     "warp-masque-accounts",
			"version":  1,
			"accounts": list,
		}
		data, err = json.MarshalIndent(doc, "", "  ")
		return "家链-WARP-全部账户-" + date + ".json", data, err
	}
	idx := s.findLocked(id)
	if idx < 0 {
		if id != "" {
			return "", nil, fmt.Errorf("账户不存在")
		}
		idx = s.findLocked(s.currentID)
		if idx < 0 {
			idx = 0
		}
	}
	entry := s.accounts[idx]
	doc := exportEntry(entry)
	doc["type"] = "warp-masque-account"
	doc["version"] = 1
	data, err = json.MarshalIndent(doc, "", "  ")
	return "家链-WARP-" + sanitizeFilename(entry.Name) + "-" + date + ".json", data, err
}

// exportEntry 生成双写字段名的单账户导出对象。
func exportEntry(a model.AccountEntry) map[string]any {
	return map[string]any{
		"name":             a.Name,
		"createdAt":        a.CreatedAt.Format(time.RFC3339),
		"privateKey":       a.Account.PrivateKey,
		"private_key":      a.Account.PrivateKey,
		"publicKey":        a.Account.PublicKey,
		"public_key":       a.Account.PublicKey,
		"peerPublicKey":    a.Account.PublicKey,
		"endpoint_pub_key": a.Account.PublicKey,
		"v4":               a.Account.V4,
		"ipv4":             a.Account.V4,
		"v6":               a.Account.V6,
		"ipv6":             a.Account.V6,
	}
}

// sanitizeFilename 净化文件名片段：非法字符换 -、去首尾点横、
// 截 40 字、空则「账户」。
func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if unicode.IsControl(r) || strings.ContainsRune(`\/:*?"<>|`, r) {
			b.WriteRune('-')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ".- ")
	runes := []rune(out)
	if len(runes) > 40 {
		out = strings.Trim(string(runes[:40]), ".- ")
	}
	if out == "" {
		return "账户"
	}
	return out
}
