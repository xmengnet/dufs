// Package utils 提供通用工具函数。
// 对应 Rust 版本的 utils.rs。
package utils

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// EncodeURI 对 URL 路径进行百分号编码，保留 /。
func EncodeURI(s string) string {
	parts := strings.Split(s, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// DecodeURI 解码百分号编码的 URL 路径。
func DecodeURI(s string) (string, error) {
	return url.PathUnescape(s)
}

// GetFileName 获取路径的最后一个分段（文件名或目录名）。
func GetFileName(path string) string {
	return filepath.Base(path)
}

// GlobMatch 检查文件名是否匹配 glob 模式（只匹配名称，不匹配路径）。
func GlobMatch(pattern, name string) bool {
	matched, err := filepath.Match(pattern, name)
	if err != nil {
		return false
	}
	return matched
}

// IsHidden 检查文件/目录名是否匹配任意隐藏 glob 模式。
func IsHidden(name string, patterns []string) bool {
	for _, pattern := range patterns {
		if GlobMatch(pattern, name) {
			return true
		}
		// 支持目录 glob（以 / 结尾），如 "*/"
		if strings.HasSuffix(pattern, "/") && GlobMatch(strings.TrimSuffix(pattern, "/"), name) {
			return true
		}
	}
	return false
}

// ParseRange 解析 Range 请求头（如 "bytes=0-499"），返回 (start, end) 对的列表。
// 若格式无效或范围超出文件大小，返回 nil。
func ParseRange(rangeHeader string, fileSize uint64) [][2]uint64 {
	unit, ranges, ok := strings.Cut(rangeHeader, "=")
	if !ok || unit != "bytes" {
		return nil
	}

	var result [][2]uint64
	for _, part := range strings.Split(ranges, ",") {
		part = strings.TrimSpace(part)
		startStr, endStr, _ := strings.Cut(part, "-")

		var start, end uint64
		if startStr == "" {
			// suffix range: bytes=-N
			offset, err := parseUint(endStr)
			if err != nil || offset > fileSize {
				return nil
			}
			start = fileSize - offset
			end = fileSize - 1
		} else {
			s, err := parseUint(startStr)
			if err != nil || s >= fileSize {
				return nil
			}
			start = s
			if endStr == "" {
				end = fileSize - 1
			} else {
				e, err := parseUint(endStr)
				if err != nil || e >= fileSize {
					return nil
				}
				end = e
			}
		}
		result = append(result, [2]uint64{start, end})
	}
	return result
}

func parseUint(s string) (uint64, error) {
	var v uint64
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &v)
	return v, err
}

// DetectContentType 探测文件的 MIME 类型。
// 优先按扩展名，其次读取文件头字节检测。
func DetectContentType(path string) string {
	// 1. 尝试按扩展名
	ext := filepath.Ext(path)
	if ext != "" {
		if t := mime.TypeByExtension(ext); t != "" {
			return t
		}
	}

	// 2. 读取文件头 512 字节检测
	f, err := os.Open(path)
	if err != nil {
		return "application/octet-stream"
	}
	defer f.Close()

	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	return http.DetectContentType(buf[:n])
}

// IsTextFile 判断文件是否为文本文件（用于决定是否可以在线编辑）。
func IsTextFile(path string, maxSize int64) bool {
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxSize {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, 1024)
	n, _ := f.Read(buf)
	if n == 0 {
		return true // 空文件视为文本
	}
	// 检查是否含有 null 字节（二进制文件特征）
	for _, b := range buf[:n] {
		if b == 0 {
			return false
		}
	}
	return true
}

// SHA256File 计算文件的 SHA256 散列，返回十六进制字符串。
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// NormalizePath 将 OS 路径分隔符统一为 /（用于 URL 生成）。
func NormalizePath(p string) string {
	return filepath.ToSlash(p)
}

// DetectNoscript 检测请求 User-Agent 是否属于纯文本或命令行客户端。
// 对应 Rust 版本的 detect_noscript。
func DetectNoscript(userAgent string) bool {
	ua := strings.ToLower(userAgent)
	prefixes := []string{
		"lynx/", "w3m/", "links ", "elinks/", "curl/", "wget/", "httpie/", "aria2/",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(ua, p) {
			return true
		}
	}
	return false
}
