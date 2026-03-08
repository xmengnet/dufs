// Package middleware 提供 HTTP 中间件。
// 对应 Rust 版本的 http_logger.rs。
package middleware

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// Logger 是 HTTP 访问日志中间件。
// 支持自定义日志格式，变量使用 $ 前缀。
//
// 支持的变量：
//   - $remote_addr   客户端 IP
//   - $remote_user   认证用户名
//   - $request       完整请求行（如 "GET /path HTTP/1.1"）
//   - $status        HTTP 状态码
//   - $http_<name>   任意请求头（如 $http_user_agent）
type Logger struct {
	format string     // 日志格式模板
	logger *log.Logger
}

// NewLogger 创建日志中间件。format 为空时禁用日志。
func NewLogger(format, logFile string) (*Logger, error) {
	out := os.Stdout
	if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return nil, fmt.Errorf("无法打开日志文件 %s: %w", logFile, err)
		}
		out = f
	}
	return &Logger{
		format: format,
		logger: log.New(out, "", 0),
	}, nil
}

// responseRecorder 包装 http.ResponseWriter，记录状态码。
type responseRecorder struct {
	http.ResponseWriter
	statusCode int
}

func (r *responseRecorder) WriteHeader(code int) {
	r.statusCode = code
	r.ResponseWriter.WriteHeader(code)
}

// Middleware 返回一个记录 HTTP 日志的中间件函数。
func (l *Logger) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &responseRecorder{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rec, r)

		if l.format == "" {
			return // 日志已禁用
		}

		msg := l.format
		// 替换变量
		msg = strings.ReplaceAll(msg, "$remote_addr", remoteAddr(r))
		msg = strings.ReplaceAll(msg, "$remote_user", remoteUser(r))
		msg = strings.ReplaceAll(msg, "$request", requestLine(r))
		msg = strings.ReplaceAll(msg, "$status", fmt.Sprintf("%d", rec.statusCode))

		// 替换 $http_<name> 变量
		msg = replaceHTTPVars(msg, r)

		timestamp := time.Now().Format("2006-01-02T15:04:05-07:00")
		l.logger.Printf("%s INFO - %s", timestamp, msg)
	})
}

func remoteAddr(r *http.Request) string {
	// 优先取 X-Forwarded-For
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.SplitN(xff, ",", 2)[0]
	}
	// 去掉端口号
	addr := r.RemoteAddr
	if host, _, err := splitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func splitHostPort(addr string) (host, port string, err error) {
	// 简单处理 [::1]:port 和 127.0.0.1:port
	if strings.HasPrefix(addr, "[") {
		end := strings.LastIndex(addr, "]")
		if end < 0 {
			return addr, "", fmt.Errorf("invalid addr")
		}
		host = addr[1:end]
		if end+1 < len(addr) && addr[end+1] == ':' {
			port = addr[end+2:]
		}
		return
	}
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return addr, "", nil
	}
	return addr[:idx], addr[idx+1:], nil
}

func remoteUser(r *http.Request) string {
	// 从请求上下文中取认证用户名（由 handler 注入）
	if v := r.Context().Value(contextKeyUser{}); v != nil {
		return v.(string)
	}
	return "-"
}

func requestLine(r *http.Request) string {
	return fmt.Sprintf("%s %s %s", r.Method, r.RequestURI, r.Proto)
}

func replaceHTTPVars(s string, r *http.Request) string {
	var result strings.Builder
	i := 0
	for i < len(s) {
		if s[i] != '$' || !strings.HasPrefix(s[i:], "$http_") {
			result.WriteByte(s[i])
			i++
			continue
		}
		// 找到 $http_<name>，提取 name
		start := i + len("$http_")
		end := start
		for end < len(s) && (s[end] == '_' || (s[end] >= 'a' && s[end] <= 'z') || (s[end] >= 'A' && s[end] <= 'Z') || (s[end] >= '0' && s[end] <= '9')) {
			end++
		}
		name := s[start:end]
		// 转换为标准 Header 名称
		headerName := strings.ReplaceAll(name, "_", "-")
		headerName = http.CanonicalHeaderKey(headerName)
		val := r.Header.Get(headerName)
		if val == "" {
			val = "-"
		}
		result.WriteString(val)
		i = end
	}
	return result.String()
}

// contextKeyUser 是存储已认证用户名的 context key。
type contextKeyUser struct{}

// ContextKeyUser 导出给 handler 使用。
var ContextKeyUser = contextKeyUser{}
