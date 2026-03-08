// Package handler 实现所有 HTTP 请求处理逻辑。
// 对应 Rust 版本的 server.rs（业务处理部分）。
//
// 本文件定义核心结构 Server 和主路由分发逻辑。
// 各具体功能（文件下载、上传、目录列表、WebDAV 等）在同包的其他文件中实现。
package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/xmengnet/dufs/auth"
	"github.com/xmengnet/dufs/config"
	"github.com/xmengnet/dufs/middleware"
	"github.com/xmengnet/dufs/utils"
)

// 内嵌前端资源（在 main.go 中通过 go:embed 注入）
var (
	IndexHTML  string
	IndexCSS   string
	IndexJS    string
	FaviconICO []byte
)

const (
	healthCheckPath        = "__dufs__/health"
	bufSize                = 65536
	editableTextMaxSize    = 4194304  // 4MB
	resumeUploadMinSize    = 20971520 // 20MB
	maxSubpathsCount       = 1000
)

// Server 是核心 HTTP 处理器，持有所有运行时状态。
// 它实现 http.Handler 接口。
type Server struct {
	cfg             *config.Config
	ac              *auth.AccessControl
	assetsPrefix    string         // 内置资源的 URL 前缀，如 "__dufs_v0.1.0__/"
	singleFileReqPaths []string   // 单文件模式下合法的请求路径
	html            string        // index.html 内容（内置或外部）
	ctx             context.Context // 用于优雅停止信号
}

// New 创建一个新的 Server 实例。
func New(cfg *config.Config, ac *auth.AccessControl, ctx context.Context) (*Server, error) {
	const version = "0.1.0" // Go 版本号
	assetsPrefix := fmt.Sprintf("__dufs_v%s__/", version)

	// 选择 HTML 模板
	html := IndexHTML
	if cfg.Assets != "" {
		data, err := os.ReadFile(filepath.Join(cfg.Assets, "index.html"))
		if err != nil {
			return nil, fmt.Errorf("读取自定义 assets 失败: %w", err)
		}
		html = string(data)
	}

	// 单文件模式下预计算合法请求路径
	var singleFilePaths []string
	if cfg.PathIsFile {
		uriPfx := cfg.URIPrefix
		name := utils.GetFileName(cfg.ServePath)
		singleFilePaths = []string{
			uriPfx,
			strings.TrimSuffix(uriPfx, "/"),
			utils.EncodeURI(uriPfx + name),
		}
	}

	return &Server{
		cfg:             cfg,
		ac:              ac,
		assetsPrefix:    assetsPrefix,
		singleFileReqPaths: singleFilePaths,
		html:            html,
		ctx:             ctx,
	}, nil
}

// ServeHTTP 实现 http.Handler，是请求处理的总入口。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqPath := r.URL.Path

	// --- 处理内置/外部静态资源 ---
	if strings.HasPrefix(reqPath, "/"+s.assetsPrefix) {
		s.handleAssets(w, r)
		if s.cfg.EnableCors {
			addCORSHeaders(w)
		}
		return
	}

	// --- 健康检查 ---
	trimmed := strings.TrimPrefix(reqPath, s.cfg.URIPrefix)
	if trimmed == healthCheckPath {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"OK"}`)
		return
	}

	// --- CORS 预检 ---
	if s.cfg.EnableCors {
		addCORSHeaders(w)
	}

	// --- 主业务逻辑 ---
	s.handle(w, r)
}

// handle 执行主路由分发。
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	reqPath := r.URL.Path
	method := r.Method

	// 解析相对路径（去掉 URI 前缀）
	// ok=false 表示路径完全不匹配前缀（真正无效），ok=true 且 relPath="" 表示根路径（合法）
	relPath, ok := s.resolvePath(reqPath)
	if !ok {
		http.Error(w, "Invalid Path", http.StatusBadRequest)
		return
	}

	// 解析查询参数
	queryParams := parseQueryParams(r.URL.RawQuery)

	// 检测 Microsoft WebDAV 客户端（需要特殊处理）
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	isMSWebDAV := strings.HasPrefix(ua, "microsoft-webdav-miniredir/")
	if isMSWebDAV {
		w.Header().Set("Connection", "close")
	}

	// 认证鉴权
	token := queryParams["token"]
	guard := s.ac.Guard(relPath, method, r, token, isMSWebDAV)

	// 将认证用户名注入 context，供日志中间件读取
	if guard.User != "" {
		r = r.WithContext(context.WithValue(r.Context(), middleware.ContextKeyUser, guard.User))
	}

	switch {
	case guard.NeedAuth:
		auth.WWWAuthenticate(w, s.ac.UseHashedPassword())
		w.WriteHeader(http.StatusUnauthorized)
		return
	case guard.AccessPaths == nil:
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	accessPaths := guard.AccessPaths
	user := guard.User

	// CHECKAUTH / LOGOUT 特殊方法
	switch method {
	case "CHECKAUTH":
		if user != "" {
			fmt.Fprint(w, user)
		} else if _, ok := queryParams["login"]; ok || !accessPaths.Perm.IsReadWrite() {
			auth.WWWAuthenticate(w, s.ac.UseHashedPassword())
			w.WriteHeader(http.StatusUnauthorized)
		}
		return
	case "LOGOUT":
		auth.WWWAuthenticate(w, s.ac.UseHashedPassword())
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// Token 生成接口
	if _, ok := queryParams["tokengen"]; ok {
		token, err := s.ac.GenerateToken(relPath, user)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, token)
		return
	}

	// 单文件服务模式
	if s.cfg.PathIsFile {
		for _, p := range s.singleFileReqPaths {
			if p == reqPath {
				s.handleSendFile(w, r, s.cfg.ServePath)
				return
			}
		}
		http.NotFound(w, r)
		return
	}

	// 拼接真实文件系统路径
	fsPath := filepath.Join(s.cfg.ServePath, filepath.FromSlash(relPath))

	// 安全检查：确保路径在 ServePath 内
	if !s.isContained(fsPath) {
		http.NotFound(w, r)
		return
	}

	// 获取文件/目录元信息
	fi, statErr := os.Lstat(fsPath)
	isMiss := statErr != nil
	isDir := !isMiss && fi.IsDir()
	isFile := !isMiss && fi.Mode().IsRegular()

	headOnly := method == http.MethodHead

	// 主路由分发——按 HTTP 方法分配处理函数
	switch method {
	case http.MethodGet, http.MethodHead:
		s.handleGet(w, r, fsPath, relPath, isDir, isFile, isMiss, headOnly, user, accessPaths, queryParams)

	case http.MethodPut:
		if isDir || !s.cfg.AllowUpload || (!s.cfg.AllowDelete && !isMiss && fi.Size() > 0) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		s.handleUpload(w, r, fsPath, nil)

	case http.MethodPatch:
		if isMiss {
			http.NotFound(w, r)
			return
		}
		if !s.cfg.AllowUpload {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		offset, err := parseUploadOffset(r.Header, uint64(fi.Size()))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if offset == nil {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if *offset < uint64(fi.Size()) && !s.cfg.AllowDelete {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		s.handleUpload(w, r, fsPath, offset)

	case http.MethodDelete:
		if !s.cfg.AllowDelete {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if isMiss {
			http.NotFound(w, r)
			return
		}
		s.handleDelete(w, fsPath, isDir)

	default:
		s.handleWebDAV(w, r, fsPath, relPath, method, isDir, isFile, isMiss, user, accessPaths)
	}
}

// handleGet 处理 GET/HEAD 请求的子路由。
func (s *Server) handleGet(
	w http.ResponseWriter, r *http.Request,
	fsPath, relPath string,
	isDir, isFile, isMiss, headOnly bool,
	user string, accessPaths *auth.AccessPaths,
	queryParams map[string]string,
) {
	_, wantZip := queryParams["zip"]
	_, wantSearch := queryParams["q"]
	_, wantEdit := queryParams["edit"]
	_, wantView := queryParams["view"]
	_, wantHash := queryParams["hash"]

	if isDir {
		if wantZip && !s.cfg.AllowArchive {
			http.Error(w, "Zip archive is disabled", http.StatusForbidden)
			return
		}
		switch {
		case wantZip:
			s.handleZipDir(w, r, fsPath, headOnly, accessPaths)
		case wantSearch && s.cfg.AllowSearch:
			s.handleSearchDir(w, r, fsPath, headOnly, user, accessPaths, queryParams)
		case s.cfg.RenderTryIndex || s.cfg.RenderIndex || s.cfg.RenderSpa:
			s.handleRenderIndex(w, r, fsPath, headOnly, user, accessPaths, queryParams)
		default:
			s.handleListDir(w, r, fsPath, true, headOnly, user, accessPaths, queryParams)
		}
	} else if isFile {
		if wantHash && !s.cfg.AllowHash {
			http.Error(w, "Resource hash is disabled", http.StatusForbidden)
			return
		}
		switch {
		case wantEdit:
			s.handleEditFile(w, r, fsPath, "edit", headOnly, user)
		case wantView:
			s.handleEditFile(w, r, fsPath, "view", headOnly, user)
		case wantHash:
			s.handleHashFile(w, r, fsPath, headOnly)
		default:
			s.handleSendFile(w, r, fsPath)
		}
	} else if s.cfg.RenderSpa {
		s.handleRenderSpa(w, r, fsPath, headOnly)
	} else if s.cfg.AllowUpload && strings.HasSuffix(r.URL.Path, "/") {
		s.handleListDir(w, r, fsPath, false, headOnly, user, accessPaths, queryParams)
	} else {
		http.NotFound(w, r)
	}
}

// handleAssets 服务内置或外部静态资源文件。
func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	reqPath := r.URL.Path
	name := strings.TrimPrefix(reqPath, "/"+s.assetsPrefix)

	// 设置超长缓存（资源 URL 含版本号，内容不变）
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if s.cfg.Assets != "" {
		// 外部资源目录
		filePath := filepath.Join(s.cfg.Assets, name)
		if _, err := os.Stat(filePath); err != nil {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filePath)
		return
	}

	// 内置资源
	switch name {
	case "index.js":
		w.Header().Set("Content-Type", "application/javascript; charset=UTF-8")
		fmt.Fprint(w, IndexJS)
	case "index.css":
		w.Header().Set("Content-Type", "text/css; charset=UTF-8")
		fmt.Fprint(w, IndexCSS)
	case "favicon.ico":
		w.Header().Set("Content-Type", "image/x-icon")
		w.Write(FaviconICO)
	default:
		http.NotFound(w, r)
	}
}

// resolvePath 将请求路径转换为相对于 ServePath 的路径字符串。
// 返回 (relPath, true) 表示合法路径（relPath 为空字符串时表示根目录）。
// 返回 ("", false) 表示路径不匹配 URIPrefix，属于无效请求。
func (s *Server) resolvePath(reqPath string) (string, bool) {
	uriPfx := s.cfg.URIPrefix

	// 必须以 URIPrefix 开头
	// 也允许 reqPath 是 URIPrefix 去掉末尾 / 的形式（浏览器有时会发这样的请求）
	var rel string
	if r, found := strings.CutPrefix(reqPath, uriPfx); found {
		rel = r
	} else if reqPath+"/" == uriPfx {
		// 如 URIPrefix="/myapp/"，请求 "/myapp" → 合法，视作根目录
		rel = ""
	} else {
		return "", false
	}

	// path.Clean 规范化，防止 ../（路径穿越）
	cleaned := path.Clean("/" + rel)
	// 去掉前导 /，根目录此时为空字符串
	cleaned = strings.TrimPrefix(cleaned, "/")
	return cleaned, true
}

// isContained 检查路径是否在 ServePath 内（防止路径穿越攻击）。
func (s *Server) isContained(p string) bool {
	rel, err := filepath.Rel(s.cfg.ServePath, p)
	if err != nil {
		return false
	}
	return !strings.HasPrefix(rel, "..")
}

// parseQueryParams 将查询字符串解析为 map。
func parseQueryParams(query string) map[string]string {
	m := make(map[string]string)
	if query == "" {
		return m
	}
	for _, part := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(part, "=")
		m[k] = v
	}
	return m
}

// parseUploadOffset 解析断点上传的 X-Update-Range 头并返回偏移量。
// 返回 nil 表示不是断点上传请求。
func parseUploadOffset(headers http.Header, currentSize uint64) (*uint64, error) {
	xRange := headers.Get("X-Update-Range")
	if xRange == "" {
		return nil, nil
	}
	if xRange == "append" {
		return &currentSize, nil
	}
	// 格式：bytes=<start>-
	if !strings.HasPrefix(xRange, "bytes=") {
		return nil, fmt.Errorf("无效的 X-Update-Range: %s", xRange)
	}
	s := strings.TrimPrefix(xRange, "bytes=")
	s = strings.TrimSuffix(s, "-")
	var offset uint64
	if _, err := fmt.Sscanf(s, "%d", &offset); err != nil {
		return nil, fmt.Errorf("无效的 X-Update-Range: %s", xRange)
	}
	return &offset, nil
}

// addCORSHeaders 添加 CORS 响应头。
func addCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Allow-Methods", "*")
	w.Header().Set("Access-Control-Allow-Headers", "*")
}

// setWebDAVHeaders 设置 WebDAV 支持的方法列表。
func setWebDAVHeaders(w http.ResponseWriter) {
	w.Header().Set("Allow", "GET, HEAD, OPTIONS, DELETE, PUT, PATCH, PROPFIND, MKCOL, COPY, MOVE, LOCK, UNLOCK")
	w.Header().Set("DAV", "1, 2")
	w.Header().Set("MS-Author-Via", "DAV")
}

// sendIndex 构造目录列表 JSON，并渲染到 index.html 中返回给客户端。
func (s *Server) sendIndex(
	w http.ResponseWriter, r *http.Request,
	dirPath string, entries []PathItem,
	exist bool, headOnly bool,
	user string, accessPaths *auth.AccessPaths,
	queryParams map[string]string,
) {
	// 排序（调用 dir.go 中的 SortEntries）
	SortEntries(entries, queryParams["sort"], queryParams["order"])

	// 计算当前目录相对 ServePath 的 href
	// 根目录时 filepath.Rel 返回 "."，需要特殊处理为 "/"
	rel, _ := filepath.Rel(s.cfg.ServePath, dirPath)
	rel = utils.NormalizePath(rel)
	var href string
	if rel == "." || rel == "" {
		href = "/"
	} else {
		href = "/" + rel + "/"
	}
	// 附加 URI 前缀（若有路径前缀配置）
	if s.cfg.URIPrefix != "/" {
		href = strings.TrimSuffix(s.cfg.URIPrefix, "/") + href
	}

	// 确保 Paths 不会为 nil（JSON 序列化为 null 会导致前端错误）
	paths := entries
	if paths == nil {
		paths = []PathItem{}
	}

	// 构造传给前端的数据结构
	data := IndexData{
		Kind:         "Index", // 前端需要这个字段来进入目录列表渲染分支
		Href:         href,
		URIPrefix:    s.cfg.URIPrefix,
		AllowUpload:  s.cfg.AllowUpload,
		AllowDelete:  s.cfg.AllowDelete,
		AllowSearch:  s.cfg.AllowSearch,
		AllowArchive: s.cfg.AllowArchive,
		Auth:         s.ac.HasUsers(),
		User:         user,
		Paths:        paths,
		DirExists:    exist, // 对应 JS 里的 DATA.dir_exists
	}

	// json 输出逻辑（由 `/?json` 触发）
	_, wantJSON := queryParams["json"]
	if wantJSON {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if headOnly {
			return
		}
		// 美化输出 JSON（与 Rust 版本一致）
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		encoder.Encode(data)
		return
	}

	// noscript 输出简易 HTML 日录列表
	_, wantNoscript := queryParams["noscript"]
	if !wantNoscript {
		userAgent := r.Header.Get("User-Agent")
		wantNoscript = utils.DetectNoscript(userAgent)
	}
	if wantNoscript {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if headOnly {
			return
		}
		htmlStr := GenerateNoscriptHTML(&data)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(htmlStr)))
		fmt.Fprint(w, htmlStr)
		return
	}

	// -------------------------------------------------------------
	// 正常 HTML 渲染逻辑

	jsonBytes, _ := json.Marshal(data)
	indexData := base64.StdEncoding.EncodeToString(jsonBytes)

	assetsURLPfx := s.cfg.URIPrefix + s.assetsPrefix
	output := strings.ReplaceAll(s.html, "__ASSETS_PREFIX__", assetsURLPfx)
	output = strings.ReplaceAll(output, "__INDEX_DATA__", indexData)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if headOnly {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(output)))
		return
	}
	fmt.Fprint(w, output)
}

// IndexData 是传给前端 index.html 的数据结构（序列化为 JSON 后 base64 编码）。
// 字段名与前端 JS 的 DATA 对象一一对应（小写加下划线）。
type IndexData struct {
	Kind         string     `json:"kind"`         // 固定为 "Index";前端用这个字段判断渲染分支
	Href         string     `json:"href"`
	URIPrefix    string     `json:"uri_prefix"`
	AllowUpload  bool       `json:"allow_upload"`
	AllowDelete  bool       `json:"allow_delete"`
	AllowSearch  bool       `json:"allow_search"`
	AllowArchive bool       `json:"allow_archive"`
	Auth         bool       `json:"auth"`
	User         string     `json:"user"`
	Paths        []PathItem `json:"paths"`
	DirExists    bool       `json:"dir_exists"` // 目录是否存在，对应 JS 的 DATA.dir_exists
}

// PathItem 代表目录列表中的一个文件/目录条目（对应 Rust 版本的 PathItem）。
type PathItem struct {
	Name     string    `json:"name"`
	PathType string    `json:"path_type"` // "Dir" 或 "File" 或 "SymlinkDir" 或 "SymlinkFile"
	Mtime    time.Time `json:"mtime"`
	Size     uint64    `json:"size"`
}

// sortEntries 是内部调用的入口，代理到 dir.go 的 SortEntries。
func sortEntries(entries []PathItem, sortField, order string) {
	SortEntries(entries, sortField, order)
}

// EditData 是文件编辑/预览页面传给前端的数据。
type EditData struct {
	Href        string `json:"href"`
	Kind        string `json:"kind"` // "edit" 或 "view"
	URIPrefix   string `json:"uri_prefix"`
	AllowUpload bool   `json:"allow_upload"`
	AllowDelete bool   `json:"allow_delete"`
	Auth        bool   `json:"auth"`
	User        string `json:"user"`
	Editable    bool   `json:"editable"`
}
