// Package auth 实现认证与访问控制。
// 对应 Rust 版本的 auth.rs。
//
// 支持三种认证方式：
//   - Basic Auth（明文或 SHA-512 crypt 散列密码）
//   - Digest Auth（MD5/nonce/qop=auth）
//   - Ed25519 Token（URL 安全，有效期3天）
//
// 访问控制通过 AccessPaths 权限树实现，支持按路径粒度分配三级权限：
//   - IndexOnly：仅允许浏览目录索引（不能读文件内容）
//   - ReadOnly：允许读
//   - ReadWrite：允许读写
package auth

import (
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"encoding/base64"

	"github.com/google/uuid"
)

// ---- 常量 ----

const (
	realm              = "DUFS"
	digestAuthTimeout  = 60 * 60 * 24 * 7 // 7天（秒）
	tokenExpiration    = 1000 * 60 * 60 * 24 * 3 // 3天（毫秒）
)

// nonceSecret 是 nonce 生成用的服务端随机密钥（启动时随机生成一次）。
var nonceSecret []byte

func init() {
	nonceSecret = make([]byte, 32)
	if _, err := rand.Read(nonceSecret); err != nil {
		panic("无法生成 nonce 密钥: " + err.Error())
	}
}

// ---- 权限枚举 ----

// AccessPerm 表示访问权限级别（值越大权限越高，便于比较）。
type AccessPerm int

const (
	PermIndexOnly  AccessPerm = 0 // 仅允许浏览目录列表
	PermReadOnly   AccessPerm = 1 // 允许读取文件
	PermReadWrite  AccessPerm = 2 // 允许读写
)

func (p AccessPerm) String() string {
	switch p {
	case PermIndexOnly:
		return "index-only"
	case PermReadOnly:
		return "read-only"
	default:
		return "read-write"
	}
}

// IsReadWrite 快捷方法。
func (p AccessPerm) IsReadWrite() bool { return p == PermReadWrite }

// IsIndexOnly 快捷方法。
func (p AccessPerm) IsIndexOnly() bool { return p == PermIndexOnly }

// ---- AccessPaths 权限树 ----

// AccessPaths 是一棵字典树（trie），按 URL 路径分段存储路径权限。
// 根节点的 Perm 是默认权限，子节点可以覆盖（只能收紧，不能放宽）。
//
// 例如规则 "@/:rw,/secret:ro" 会生成：
//
//	root(ReadWrite)
//	  └── "secret"(ReadOnly)
type AccessPaths struct {
	Perm     AccessPerm
	Children map[string]*AccessPaths
}

// NewAccessPaths 创建只有根节点的权限树。
func NewAccessPaths(perm AccessPerm) *AccessPaths {
	return &AccessPaths{Perm: perm}
}

// setPerm 设置权限（只允许升级，不会降级已有权限）。
func (ap *AccessPaths) setPerm(perm AccessPerm) {
	if perm > ap.Perm {
		ap.Perm = perm
		// 删掉权限不高于新值的所有子节点（被父节点覆盖了）
		for k, child := range ap.Children {
			if child.Perm <= perm {
				delete(ap.Children, k)
			}
		}
	}
}

// Merge 解析路径权限字符串（如 "/:rw,/dir1,/dir2:ro"）并合并到当前树。
func (ap *AccessPaths) Merge(paths string) error {
	for _, item := range strings.Split(strings.Trim(paths, ","), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		path, perm, err := parsePathPerm(item)
		if err != nil {
			return err
		}
		ap.add(path, perm)
	}
	return nil
}

// parsePathPerm 解析 "/path:rw"  或 "/path:ro" 或 "/path" 格式。
func parsePathPerm(s string) (path string, perm AccessPerm, err error) {
	if strings.HasSuffix(s, ":rw") {
		return strings.TrimSuffix(s, ":rw"), PermReadWrite, nil
	}
	if strings.HasSuffix(s, ":ro") {
		return strings.TrimSuffix(s, ":ro"), PermReadOnly, nil
	}
	// 无后缀默认 ReadOnly
	return s, PermReadOnly, nil
}

// add 将路径（以 / 开头）添加到权限树，设置对应权限。
func (ap *AccessPaths) add(path string, perm AccessPerm) {
	path = strings.Trim(path, "/")
	if path == "" {
		ap.setPerm(perm)
		return
	}
	parts := strings.SplitN(path, "/", 2)
	if ap.Children == nil {
		ap.Children = make(map[string]*AccessPaths)
	}
	child, ok := ap.Children[parts[0]]
	if !ok {
		child = &AccessPaths{}
		ap.Children[parts[0]] = child
	}
	if len(parts) == 1 {
		child.add("", perm)
	} else {
		child.add(parts[1], perm)
	}
}

// Find 在权限树中查找路径对应的 AccessPaths 节点。
// 返回 nil 表示无权访问。
func (ap *AccessPaths) Find(path string) *AccessPaths {
	parts := strings.FieldsFunc(strings.Trim(path, "/"), func(r rune) bool { return r == '/' })
	return ap.findImpl(parts, ap.Perm)
}

func (ap *AccessPaths) findImpl(parts []string, inherited AccessPerm) *AccessPaths {
	// 当前节点的生效权限：若为 IndexOnly 则继承父节点权限
	effective := ap.Perm
	if ap.Perm.IsIndexOnly() {
		effective = inherited
	}

	if len(parts) == 0 {
		if ap.Perm.IsIndexOnly() {
			return ap // 返回保留完整子树（目录索引场景）
		}
		return NewAccessPaths(effective)
	}

	child, ok := ap.Children[parts[0]]
	if !ok {
		if effective.IsIndexOnly() {
			return nil // 没有显式授权的子路径
		}
		return NewAccessPaths(effective)
	}
	return child.findImpl(parts[1:], effective)
}

// Guard 判断请求方法在当前路径下是否被允许，并返回生效的 AccessPaths。
// 返回 nil 表示无权限。
func (ap *AccessPaths) Guard(path string, method string) *AccessPaths {
	target := ap.Find(path)
	if target == nil {
		return nil
	}
	if !isReadonlyMethod(method) && !target.Perm.IsReadWrite() {
		return nil
	}
	return target
}

// isReadonlyMethod 判断 HTTP 方法是否为只读方法。
func isReadonlyMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		"PROPFIND", "CHECKAUTH", "LOGOUT":
		return true
	}
	return false
}

// ChildNames 返回当前节点的直接子路径名称列表。
func (ap *AccessPaths) ChildNames() []string {
	names := make([]string, 0, len(ap.Children))
	for k := range ap.Children {
		names = append(names, k)
	}
	return names
}

// ---- AccessControl 认证控制器 ----

// User 代表一个用户账号。
type User struct {
	Password    string       // 明文密码或 "$6$..." 散列
	AccessPaths *AccessPaths // 该用户有权访问的路径树
}

// AccessControl 管理所有用户和认证逻辑。
type AccessControl struct {
	empty             bool            // 是否未设置任何认证规则
	useHashedPassword bool            // 是否有用户使用散列密码
	users             map[string]*User
	anonymous         *AccessPaths    // 匿名用户的访问权限（nil 表示禁止匿名）
}

// NewAccessControl 解析认证规则列表，返回 AccessControl。
//
// 规则格式：
//   - "user:pass@/:rw"            — 用户 user，密码 pass，对 / 有读写权限
//   - "@/:ro"                      — 匿名用户对 / 有只读权限
//   - "user:pa|ss@/:rw|@/"        — 多规则用 | 合并在一个字符串中传递
func NewAccessControl(rawRules []string) (*AccessControl, error) {
	if len(rawRules) == 0 {
		// 无认证规则：所有操作对所有人开放（对应 Rust 的 Default）
		return &AccessControl{
			empty:     true,
			anonymous: NewAccessPaths(PermReadWrite),
		}, nil
	}

	ac := &AccessControl{
		users: make(map[string]*User),
	}

	rules := splitRules(rawRules)
	var anonymousPaths *string

	for _, rule := range rules {
		account, paths, ok := splitAccountPaths(rule)
		if !ok {
			return nil, fmt.Errorf("无效的认证规则: %q", rule)
		}

		if account == "" {
			// 匿名规则
			if anonymousPaths != nil {
				return nil, fmt.Errorf("认证规则中不允许重复的匿名规则")
			}
			anonymousPaths = &paths
		} else {
			// 用户规则
			colonIdx := strings.Index(account, ":")
			if colonIdx <= 0 || colonIdx == len(account)-1 {
				return nil, fmt.Errorf("无效的认证规则: %q（格式应为 user:pass@...）", rule)
			}
			username := account[:colonIdx]
			password := account[colonIdx+1:]

			if strings.HasPrefix(password, "$6$") {
				ac.useHashedPassword = true
			}

			// 合并路径权限
			ap := &AccessPaths{}
			if err := ap.Merge(paths); err != nil {
				return nil, fmt.Errorf("规则 %q 路径解析失败: %w", rule, err)
			}
			ac.users[username] = &User{Password: password, AccessPaths: ap}
		}
	}

	// 处理匿名用户
	if anonymousPaths != nil {
		ap := &AccessPaths{}
		if err := ap.Merge(*anonymousPaths); err != nil {
			return nil, fmt.Errorf("匿名规则路径解析失败: %w", err)
		}
		ac.anonymous = ap

		// 匿名的权限同时赋予所有已登录用户（作为"基础权限"叠加）
		for _, user := range ac.users {
			if err := user.AccessPaths.Merge(*anonymousPaths); err != nil {
				return nil, err
			}
		}
	}

	return ac, nil
}

// HasUsers 返回是否存在登录账号。
func (ac *AccessControl) HasUsers() bool {
	return len(ac.users) > 0
}

// UseHashedPassword 返回是否有用户使用散列密码（此时 Digest 认证不可用）。
func (ac *AccessControl) UseHashedPassword() bool {
	return ac.useHashedPassword
}

// GuardResult 是 Guard 方法的返回值。
type GuardResult struct {
	User        string       // 认证成功的用户名（匿名为空字符串）
	AccessPaths *AccessPaths // 生效的访问路径树（nil 表示无权访问）
	NeedAuth    bool         // 是否需要发送 401
}

// Guard 根据请求头和路径判断是否有权限，返回 GuardResult。
//
// guardOptions 参数：当为 true 时，OPTIONS 请求也需要认证（兼容 Microsoft WebDAV）。
func (ac *AccessControl) Guard(
	path, method string,
	r *http.Request,
	token string,
	guardOptions bool,
) GuardResult {
	if ac.empty {
		return GuardResult{AccessPaths: NewAccessPaths(PermReadWrite)}
	}

	// 1. Token 认证（仅 GET 方法）
	if method == http.MethodGet && token != "" {
		if user, ap, ok := ac.verifyToken(token, path); ok {
			guarded := ap.Guard(path, method)
			return GuardResult{User: user, AccessPaths: guarded}
		}
	}

	// 2. Authorization 头认证
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" {
		username := getAuthUser(authHeader)
		if username != "" {
			user, exists := ac.users[username]
			if exists {
				if method == http.MethodOptions {
					return GuardResult{User: username, AccessPaths: NewAccessPaths(PermReadOnly)}
				}
				if CheckAuth(authHeader, method, username, user.Password) {
					guarded := user.AccessPaths.Guard(path, method)
					return GuardResult{User: username, AccessPaths: guarded}
				}
			}
		}
		// Authorization 头存在但验证失败
		return GuardResult{NeedAuth: true}
	}

	// 3. OPTIONS 方法特殊处理（不需要认证时放行）
	if !guardOptions && method == http.MethodOptions {
		return GuardResult{AccessPaths: NewAccessPaths(PermReadOnly)}
	}

	// 4. 匿名访问
	if ac.anonymous != nil {
		guarded := ac.anonymous.Guard(path, method)
		return GuardResult{AccessPaths: guarded}
	}

	return GuardResult{NeedAuth: true}
}

// ---- Basic / Digest 认证 ----

// getAuthUser 从 Authorization 头中提取用户名。
func getAuthUser(authHeader string) string {
	if v, ok := strings.CutPrefix(authHeader, "Basic "); ok {
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return ""
		}
		username, _, _ := strings.Cut(string(decoded), ":")
		return username
	}
	if v, ok := strings.CutPrefix(authHeader, "Digest "); ok {
		m := parseDigestHeader(v)
		return m["username"]
	}
	return ""
}

// CheckAuth 验证 Authorization 头是否匹配给定用户名密码。
// 支持 Basic 和 Digest 认证。
func CheckAuth(authHeader, method, authUser, authPass string) bool {
	if v, ok := strings.CutPrefix(authHeader, "Basic "); ok {
		return checkBasicAuth(v, authUser, authPass)
	}
	if v, ok := strings.CutPrefix(authHeader, "Digest "); ok {
		return checkDigestAuth(v, method, authUser, authPass)
	}
	return false
}

func checkBasicAuth(encoded, authUser, authPass string) bool {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || user != authUser {
		return false
	}
	// 支持 SHA-512 crypt 散列密码（$6$...）
	if strings.HasPrefix(authPass, "$6$") {
		return verifySHA512Crypt(pass, authPass)
	}
	return pass == authPass
}

func checkDigestAuth(digestValue, method, authUser, authPass string) bool {
	m := parseDigestHeader(digestValue)
	username := m["username"]
	nonce := m["nonce"]
	response := m["response"]
	uri := m["uri"]
	qop := m["qop"]
	nc := m["nc"]
	cnonce := m["cnonce"]

	if username != authUser {
		return false
	}
	if !validateNonce(nonce) {
		return false
	}

	// HA1 = MD5(user:realm:pass)
	ha1 := md5Hex(authUser + ":" + realm + ":" + authPass)
	// HA2 = MD5(method:uri)
	ha2 := md5Hex(method + ":" + uri)

	var expected string
	if qop == "auth" || qop == "auth-int" {
		expected = md5Hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
	} else {
		expected = md5Hex(ha1 + ":" + nonce + ":" + ha2)
	}

	return expected == response
}

// parseDigestHeader 将 Digest 头的值解析为 map。
func parseDigestHeader(s string) map[string]string {
	m := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"`)
		m[k] = v
	}
	return m
}

// md5Hex 计算 MD5 并返回十六进制字符串。
func md5Hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// ---- Nonce 生成与验证 ----

// CreateNonce 生成 Digest 认证用的 nonce 值。
// 格式：8位十六进制时间戳 + 26位随机 HMAC 截断。
func CreateNonce() string {
	now := uint32(time.Now().Unix())
	h := md5.New()
	h.Write(nonceSecret)
	var tb [4]byte
	binary.BigEndian.PutUint32(tb[:], now)
	h.Write(tb[:])
	hash := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("%08x%s", now, hash[:26])
}

// validateNonce 验证 nonce 是否有效（未过期且格式正确）。
func validateNonce(nonce string) bool {
	if len(nonce) != 34 {
		return false
	}
	var secs uint32
	if _, err := fmt.Sscanf(nonce[:8], "%x", &secs); err != nil {
		return false
	}
	now := uint32(time.Now().Unix())
	if now < secs || now-secs > digestAuthTimeout {
		return false
	}
	// 验证 hash 部分
	h := md5.New()
	h.Write(nonceSecret)
	var tb [4]byte
	binary.BigEndian.PutUint32(tb[:], secs)
	h.Write(tb[:])
	hash := hex.EncodeToString(h.Sum(nil))
	return hash[:26] == nonce[8:34]
}

// WWWAuthenticate 在响应中设置 WWW-Authenticate 头。
func WWWAuthenticate(w http.ResponseWriter, useHashedPassword bool) {
	if useHashedPassword {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
	} else {
		nonce := CreateNonce()
		w.Header().Add("WWW-Authenticate",
			fmt.Sprintf(`Digest realm="%s", nonce="%s", qop="auth"`, realm, nonce))
		w.Header().Add("WWW-Authenticate",
			fmt.Sprintf(`Basic realm="%s"`, realm))
	}
}

// ---- Ed25519 Token ----

// deriveSigningKey 从用户名+密码派生 Ed25519 私钥（确定性）。
func deriveSigningKey(user, pass string) ed25519.PrivateKey {
	h := sha256.Sum256([]byte(user + ":" + pass))
	return ed25519.NewKeyFromSeed(h[:])
}

// GenerateToken 为指定用户和路径生成一个 3 天有效期的 Ed25519 Token。
// Token 格式（hex 编码）：64字节签名 + 8字节过期时间戳(ms) + n字节用户名
func (ac *AccessControl) GenerateToken(path, username string) (string, error) {
	user, ok := ac.users[username]
	if !ok {
		return "", fmt.Errorf("用户 %q 不存在", username)
	}
	exp := uint64(time.Now().UnixMilli()) + tokenExpiration
	message := fmt.Sprintf("%s:%d", path, exp)

	privKey := deriveSigningKey(username, user.Password)
	sig := ed25519.Sign(privKey, []byte(message))

	raw := make([]byte, 0, 64+8+len(username))
	raw = append(raw, sig...)
	var expBytes [8]byte
	binary.BigEndian.PutUint64(expBytes[:], exp)
	raw = append(raw, expBytes[:]...)
	raw = append(raw, []byte(username)...)

	return hex.EncodeToString(raw), nil
}

// verifyToken 验证 Token，返回用户名和对应的 AccessPaths。
func (ac *AccessControl) verifyToken(token, path string) (string, *AccessPaths, bool) {
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) < 72 {
		return "", nil, false
	}
	sig := raw[:64]
	exp := binary.BigEndian.Uint64(raw[64:72])
	username := string(raw[72:])

	if uint64(time.Now().UnixMilli()) > exp {
		return "", nil, false // Token 已过期
	}

	user, ok := ac.users[username]
	if !ok {
		return "", nil, false
	}

	message := fmt.Sprintf("%s:%d", path, exp)
	pubKey := deriveSigningKey(username, user.Password).Public().(ed25519.PublicKey)
	if !ed25519.Verify(pubKey, []byte(message), sig) {
		return "", nil, false
	}
	return username, user.AccessPaths, true
}

// ---- SHA-512 crypt 验证（简化版，兼容 $6$ 格式）----

// verifySHA512Crypt 验证明文密码是否匹配 $6$ 格式的散列。
// 注意：这里使用系统 crypt 调用（仅 Linux），生产环境需引入完整实现。
func verifySHA512Crypt(plain, hashed string) bool {
	// 尝试调用系统 crypt 库
	// 目前使用简单占位实现，后续在阶段三完善
	// TODO: 引入 github.com/tredoe/osutil/user/crypt 实现
	_ = plain
	_ = hashed
	return false
}

// ---- 辅助函数 ----

// splitRules 将每条规则字符串按 | 拆分为独立规则
// 注意：密码中的 | 需保留（密码先于 @/ 出现）。
func splitRules(rules []string) []string {
	var output []string
	for _, rule := range rules {
		parts := strings.Split(rule, "|")
		var current string
		for i, part := range parts {
			if strings.Contains(part, "@/") {
				current += part
				output = append(output, current)
				current = ""
			} else {
				current += part
				if i < len(parts)-1 {
					current += "|"
				}
			}
		}
		if current != "" {
			output = append(output, current)
		}
	}
	return output
}

// splitAccountPaths 将 "user:pass@/path:rw" 拆分为账号部分和路径部分。
func splitAccountPaths(s string) (account, paths string, ok bool) {
	idx := strings.Index(s, "@/")
	if idx < 0 {
		return "", "", false
	}
	return s[:idx], s[idx+1:], true
}

// NewUUID 生成随机 UUID（用于 LOCK token 等）。
func NewUUID() string {
	return uuid.New().String()
}
