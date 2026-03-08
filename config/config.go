// Package config 负责解析 CLI 参数、环境变量和 YAML 配置文件。
// 对应 Rust 版本的 args.rs。
package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/mitchellh/mapstructure"
	"gopkg.in/yaml.v3"
)

// Config 保存所有运行时配置，对应 Rust 的 Args 结构体。
type Config struct {
	// 服务根路径
	ServePath string `yaml:"serve-path"`
	// 绑定地址列表（IP 或 Unix Socket 路径）
	Bind []string `yaml:"bind"`
	// 监听端口
	Port uint16 `yaml:"port"`
	// URL 路径前缀（如 /dufs）
	PathPrefix string `yaml:"path-prefix"`
	// 隐藏的 glob 模式列表
	Hidden []string `yaml:"hidden"`
	// 认证规则列表（如 "admin:pass@/:rw"）
	Auth []string `yaml:"auth"`
	// 认证方式：digest 或 basic
	AuthMethod string `yaml:"auth-method"`

	// 权限开关
	AllowAll     bool `yaml:"allow-all"`
	AllowUpload  bool `yaml:"allow-upload"`
	AllowDelete  bool `yaml:"allow-delete"`
	AllowSearch  bool `yaml:"allow-search"`
	AllowSymlink bool `yaml:"allow-symlink"`
	AllowArchive bool `yaml:"allow-archive"`
	AllowHash    bool `yaml:"allow-hash"`

	// 功能开关
	EnableCors     bool `yaml:"enable-cors"`
	RenderIndex    bool `yaml:"render-index"`
	RenderTryIndex bool `yaml:"render-try-index"`
	RenderSpa      bool `yaml:"render-spa"`

	// 额外资源目录（覆盖内置 UI）
	Assets string `yaml:"assets"`
	// HTTP 日志格式（空字符串=禁用）
	LogFormat string `yaml:"log-format"`
	// 日志文件路径
	LogFile string `yaml:"log-file"`
	// ZIP 压缩级别：none / low / medium / high
	Compress string `yaml:"compress"`
	// TLS 证书和私钥路径
	TLSCert string `yaml:"tls-cert"`
	TLSKey  string `yaml:"tls-key"`

	// 以下字段由 Parse() 填充，不来自配置文件
	PathIsFile bool     // ServePath 是否是单个文件
	URIPrefix  string   // 经编码后的 URI 前缀（含首尾 /）
	Addrs      []BindAddr // 解析后的绑定地址
}

// BindAddr 代表一个绑定地址，可以是 IP 地址或 Unix Socket 路径。
type BindAddr struct {
	IP   net.IP // 若非空，表示 TCP 监听地址
	Path string // 若非空，表示 Unix Socket 路径
}

func (b BindAddr) String() string {
	if b.Path != "" {
		return b.Path
	}
	return b.IP.String()
}

// IsUnix 返回是否为 Unix Socket 地址。
func (b BindAddr) IsUnix() bool {
	return b.Path != ""
}

// Default 返回默认配置。
func Default() *Config {
	return &Config{
		ServePath:  ".",
		Bind:       []string{"0.0.0.0", "::"},
		Port:       5000,
		AuthMethod: "digest",
		Compress:   "low",
		LogFormat:  `$remote_addr "$request" $status`,
	}
}

// LoadFile 从 YAML 文件加载配置（覆盖 default 中的字段）。
func LoadFile(path string, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取配置文件失败: %w", err)
	}

	// 首先将 YAML 解析为 map[string]interface{}
	var rawConfig map[string]interface{}
	if err := yaml.Unmarshal(data, &rawConfig); err != nil {
		return fmt.Errorf("解析配置文件失败: %w", err)
	}

	// 使用 mapstructure 解码到 Config 结构体
	// 启用 ZeroFields: 如果 YAML 指定了切片，清空原结构体对应切片再赋值，避免 Append
	// 启用 WeaklyTypedInput 以支持把 yaml 中的 "0.0.0.0" (字符串) 自动转为 ["0.0.0.0"] (切片)
	decoderConfig := &mapstructure.DecoderConfig{
		WeaklyTypedInput: true,
		ZeroFields:       true,
		TagName:          "mapstructure",
		Result:           cfg,
	}
	decoder, err := mapstructure.NewDecoder(decoderConfig)
	if err != nil {
		return fmt.Errorf("创建 mapstructure 解码器失败: %w", err)
	}
	if err := decoder.Decode(rawConfig); err != nil {
		return fmt.Errorf("解码配置文件失败: %w", err)
	}

	return nil
}

// Parse 验证和规范化配置，填充 PathIsFile / URIPrefix / Addrs 等计算字段。
func Parse(cfg *Config) error {
	// 1. 规范化 ServePath
	absPath, err := filepath.Abs(cfg.ServePath)
	if err != nil {
		return fmt.Errorf("无效的服务路径: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return fmt.Errorf("路径 `%s` 不存在", absPath)
	}
	cfg.ServePath = absPath
	cfg.PathIsFile = !info.IsDir()

	// 2. 处理路径前缀
	cfg.PathPrefix = strings.Trim(cfg.PathPrefix, "/")
	if cfg.PathPrefix == "" {
		cfg.URIPrefix = "/"
	} else {
		cfg.URIPrefix = "/" + encodeURIPath(cfg.PathPrefix) + "/"
	}

	// 3. 处理 allow-all
	if cfg.AllowAll {
		cfg.AllowUpload = true
		cfg.AllowDelete = true
		cfg.AllowSearch = true
		cfg.AllowSymlink = true
		cfg.AllowArchive = true
		cfg.AllowHash = true
	}

	// 4. 解析绑定地址
	addrs, err := ParseAddrs(cfg.Bind)
	if err != nil {
		return err
	}
	cfg.Addrs = addrs

	// 5. 校验 Assets 目录
	if cfg.Assets != "" {
		assetsAbs, err := filepath.Abs(cfg.Assets)
		if err != nil {
			return fmt.Errorf("无效的 assets 路径: %w", err)
		}
		if _, err := os.Stat(filepath.Join(assetsAbs, "index.html")); err != nil {
			return fmt.Errorf("assets 目录 `%s` 中不存在 index.html", assetsAbs)
		}
		cfg.Assets = assetsAbs
	}

	// 6. 校验 TLS
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return fmt.Errorf("TLS 需要同时提供 --tls-cert 和 --tls-key")
	}

	// 7. 展开 Hidden 中逗号分隔的条目
	var hidden []string
	for _, h := range cfg.Hidden {
		for _, part := range strings.Split(h, ",") {
			if t := strings.TrimSpace(part); t != "" {
				hidden = append(hidden, t)
			}
		}
	}
	cfg.Hidden = hidden

	return nil
}

// ParseAddrs 将字符串地址列表解析为 BindAddr 列表并去重。
// 字符串若能解析为 IP 地址则视为 TCP 地址，否则视为 Unix Socket 路径。
func ParseAddrs(addrs []string) ([]BindAddr, error) {
	var result []BindAddr
	seen := make(map[string]bool)

	for _, addr := range addrs {
		if seen[addr] {
			continue
		}
		seen[addr] = true

		if ip := net.ParseIP(addr); ip != nil {
			result = append(result, BindAddr{IP: ip})
		} else {
			// Unix Socket：路径必须以 / 或 @ 开头
			if !strings.HasPrefix(addr, "/") && !strings.HasPrefix(addr, "@") {
				return nil, fmt.Errorf("无效的绑定地址 `%s`（不是有效 IP 也不是 Unix Socket 路径）", addr)
			}
			result = append(result, BindAddr{Path: addr})
		}
	}
	return result, nil
}

// encodeURIPath 对路径的每个分段进行百分号编码，保留 /。
func encodeURIPath(s string) string {
	parts := strings.Split(s, "/")
	for i, p := range parts {
		parts[i] = urlEscapeSegment(p)
	}
	return strings.Join(parts, "/")
}

// urlEscapeSegment 编码 URI 路径分段中需要编码的字符。
func urlEscapeSegment(s string) string {
	var sb strings.Builder
	for _, b := range []byte(s) {
		// 字母、数字、-._~!$&'()*+,;=:@ 不需要编码
		if isUnreserved(b) {
			sb.WriteByte(b)
		} else {
			fmt.Fprintf(&sb, "%%%02X", b)
		}
	}
	return sb.String()
}

func isUnreserved(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '_' || b == '.' || b == '~'
}
