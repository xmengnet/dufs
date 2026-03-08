// 本文件实现 WebDAV 协议处理函数：
//   - PROPFIND：列举文件/目录属性（WebDAV 必需）
//   - MKCOL：创建目录
//   - COPY：复制文件
//   - MOVE：移动/重命名文件或目录
//   - LOCK/UNLOCK：假锁（兼容 Office 等客户端）
//   - PROPPATCH：属性修改（返回 403，不真正支持）
//   - OPTIONS：返回支持的方法列表
//
// 对应 Rust 版本 server.rs 中的 handle_propfind_* / handle_mkcol / handle_copy / handle_move / handle_lock 等。
package handler

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/xmengnet/dufs/auth"
	"github.com/xmengnet/dufs/utils"
)

// handleWebDAV 分发 WebDAV 扩展方法。
func (s *Server) handleWebDAV(
	w http.ResponseWriter, r *http.Request,
	fsPath, relPath, method string,
	isDir, isFile, isMiss bool,
	user string, accessPaths *auth.AccessPaths,
) {
	switch method {
	case http.MethodOptions:
		setWebDAVHeaders(w)
		w.WriteHeader(http.StatusOK)

	case "PROPFIND":
		if isDir {
			s.handlePropfindDir(w, r, fsPath, accessPaths)
		} else if isFile {
			s.handlePropfindFile(w, r, fsPath)
		} else {
			http.NotFound(w, r)
		}

	case "PROPPATCH":
		if isFile {
			s.handleProppatch(w, relPath)
		} else {
			http.NotFound(w, r)
		}

	case "MKCOL":
		if !s.cfg.AllowUpload {
			http.Error(w, "Forbidden", http.StatusForbidden)
		} else if !isMiss {
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprint(w, "Already exists")
		} else {
			s.handleMkcol(w, fsPath)
		}

	case "COPY":
		if !s.cfg.AllowUpload {
			http.Error(w, "Forbidden", http.StatusForbidden)
		} else if isMiss {
			http.NotFound(w, r)
		} else {
			s.handleCopy(w, r, fsPath)
		}

	case "MOVE":
		if !s.cfg.AllowUpload || !s.cfg.AllowDelete {
			http.Error(w, "Forbidden", http.StatusForbidden)
		} else if isMiss {
			http.NotFound(w, r)
		} else {
			s.handleMove(w, r, fsPath)
		}

	case "LOCK":
		if isFile {
			s.handleLock(w, r, r.URL.Path, r.Header.Get("Authorization") != "")
		} else {
			http.NotFound(w, r)
		}

	case "UNLOCK":
		if isMiss {
			http.NotFound(w, r)
		}
		// 假解锁：永远成功

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// handlePropfindDir 处理目录的 PROPFIND 请求，返回目录及子项属性。
// 对应 Rust 的 handle_propfind_dir。
func (s *Server) handlePropfindDir(w http.ResponseWriter, r *http.Request, dirPath string, accessPaths *auth.AccessPaths) {
	depth := r.Header.Get("Depth")
	if depth == "" {
		depth = "1"
	}
	if depth != "0" && depth != "1" {
		http.Error(w, "Invalid Depth: only 0 and 1 are supported", http.StatusBadRequest)
		return
	}

	var items []davItem
	if item, ok := toDavItem(dirPath, s.cfg.ServePath); ok {
		items = append(items, item)
	}

	if depth == "1" {
		entries, err := s.listDir(dirPath, accessPaths)
		if err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		for _, entry := range entries {
			fullPath := filepath.Join(dirPath, entry.Name)
			if item, ok := toDavItem(fullPath, s.cfg.ServePath); ok {
				items = append(items, item)
			}
		}
	}

	sendMultiStatus(w, s.cfg.URIPrefix, items)
}

// handlePropfindFile 处理文件的 PROPFIND 请求，返回单个文件属性。
// 对应 Rust 的 handle_propfind_file。
func (s *Server) handlePropfindFile(w http.ResponseWriter, r *http.Request, filePath string) {
	item, ok := toDavItem(filePath, s.cfg.ServePath)
	if !ok {
		http.NotFound(w, r)
		return
	}
	sendMultiStatus(w, s.cfg.URIPrefix, []davItem{item})
}

// handleMkcol 创建目录（MKCOL 方法）。
// 对应 Rust 的 handle_mkcol。
func (s *Server) handleMkcol(w http.ResponseWriter, dirPath string) {
	if err := os.MkdirAll(dirPath, 0755); err != nil {
		http.Error(w, "Failed to create directory: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// handleCopy 复制文件（COPY 方法，不支持目录复制）。
// 对应 Rust 的 handle_copy。
func (s *Server) handleCopy(w http.ResponseWriter, r *http.Request, srcPath string) {
	dest := s.extractDest(w, r)
	if dest == "" {
		return
	}

	fi, err := os.Lstat(srcPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if fi.IsDir() {
		http.Error(w, "Cannot COPY directories", http.StatusForbidden)
		return
	}

	if !s.isContained(dest) {
		http.Error(w, "Invalid Destination", http.StatusBadRequest)
		return
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		http.Error(w, "Failed to create parent dir: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if err := copyFile(srcPath, dest); err != nil {
		http.Error(w, "Copy failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleMove 移动/重命名文件或目录（MOVE 方法）。
// 对应 Rust 的 handle_move。
func (s *Server) handleMove(w http.ResponseWriter, r *http.Request, srcPath string) {
	dest := s.extractDest(w, r)
	if dest == "" {
		return
	}

	if !s.isContained(dest) {
		http.Error(w, "Invalid Destination", http.StatusBadRequest)
		return
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		http.Error(w, "Failed to create parent dir: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if err := os.Rename(srcPath, dest); err != nil {
		http.Error(w, "Move failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleLock 处理 LOCK 请求（假锁：不真正锁定，仅返回合法的锁信息）。
// 对应 Rust 的 handle_lock。
func (s *Server) handleLock(w http.ResponseWriter, r *http.Request, reqPath string, hasAuth bool) {
	var token string
	if hasAuth {
		token = "opaquelocktoken:" + uuid.New().String()
	} else {
		token = fmt.Sprintf("%d", time.Now().Unix())
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Lock-Token", "<"+token+">")

	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>
<D:locktoken><D:href>%s</D:href></D:locktoken>
<D:lockroot><D:href>%s</D:href></D:lockroot>
</D:activelock></D:lockdiscovery></D:prop>`, token, reqPath)
}

// handleProppatch 处理 PROPPATCH（dufs 不真正支持属性修改，固定返回 403）。
// 对应 Rust 的 handle_proppatch。
func (s *Server) handleProppatch(w http.ResponseWriter, reqPath string) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	fmt.Fprintf(w, `<D:response>
<D:href>%s</D:href>
<D:propstat>
<D:prop></D:prop>
<D:status>HTTP/1.1 403 Forbidden</D:status>
</D:propstat>
</D:response>`, reqPath)
}

// ---- WebDAV XML 辅助 ----

// davItem 代表 PROPFIND 响应中的一个资源。
type davItem struct {
	Href        string    // 资源 URI
	IsDir       bool
	Size        int64
	Mtime       time.Time
	ContentType string
	ETag        string
}

// toDavItem 将文件路径转换为 davItem。
func toDavItem(filePath, servePath string) (davItem, bool) {
	fi, err := os.Stat(filePath)
	if err != nil {
		return davItem{}, false
	}
	rel, _ := filepath.Rel(servePath, filePath)
	href := "/" + utils.NormalizePath(rel)
	if fi.IsDir() {
		href += "/"
	}

	ct := ""
	etag := ""
	if !fi.IsDir() {
		ct = utils.DetectContentType(filePath)
		etag = fileETag(fi)
	}

	return davItem{
		Href:        href,
		IsDir:       fi.IsDir(),
		Size:        fi.Size(),
		Mtime:       fi.ModTime(),
		ContentType: ct,
		ETag:        etag,
	}, true
}

// sendMultiStatus 构建并发送 207 Multi-Status XML 响应。
func sendMultiStatus(w http.ResponseWriter, uriPrefix string, items []davItem) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)

	fmt.Fprint(w, `<?xml version="1.0" encoding="utf-8"?>`)
	fmt.Fprint(w, `<D:multistatus xmlns:D="DAV:">`)
	for _, item := range items {
		fmt.Fprint(w, davXML(uriPrefix, item))
	}
	fmt.Fprint(w, `</D:multistatus>`)
}

// davXML 生成单个资源的 DAV:response XML 片段。
func davXML(uriPrefix string, item davItem) string {
	href := uriPrefix
	if uriPrefix != "/" {
		href = strings.TrimSuffix(uriPrefix, "/")
	}
	href += item.Href

	// 对 href 中的特殊字符进行 XML 转义
	safeHref := xmlEscape(href)
	mtime := item.Mtime.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")

	var sb strings.Builder
	sb.WriteString(`<D:response>`)
	sb.WriteString(`<D:href>` + safeHref + `</D:href>`)
	sb.WriteString(`<D:propstat><D:prop>`)
	sb.WriteString(`<D:getlastmodified>` + mtime + `</D:getlastmodified>`)

	if item.IsDir {
		sb.WriteString(`<D:resourcetype><D:collection/></D:resourcetype>`)
	} else {
		sb.WriteString(`<D:resourcetype/>`)
		sb.WriteString(fmt.Sprintf(`<D:getcontentlength>%d</D:getcontentlength>`, item.Size))
		if item.ContentType != "" {
			sb.WriteString(`<D:getcontenttype>` + xmlEscape(item.ContentType) + `</D:getcontenttype>`)
		}
		if item.ETag != "" {
			sb.WriteString(`<D:getetag>` + xmlEscape(item.ETag) + `</D:getetag>`)
		}
	}

	sb.WriteString(`</D:prop>`)
	sb.WriteString(`<D:status>HTTP/1.1 200 OK</D:status>`)
	sb.WriteString(`</D:propstat>`)
	sb.WriteString(`</D:response>`)
	return sb.String()
}

// xmlEscape 转义 XML 特殊字符。
func xmlEscape(s string) string {
	var sb strings.Builder
	xml.EscapeText(&sb, []byte(s))
	return sb.String()
}

// extractDest 从 Destination 请求头解析目标文件系统路径。
// 出错时直接写入错误响应并返回空字符串。
func (s *Server) extractDest(w http.ResponseWriter, r *http.Request) string {
	destHeader := r.Header.Get("Destination")
	if destHeader == "" {
		http.Error(w, "Missing Destination header", http.StatusBadRequest)
		return ""
	}

	// 解析 URL 取 Path 部分
	destPath := destHeader
	if idx := strings.Index(destHeader, "://"); idx >= 0 {
		// 去掉 scheme://host 部分
		rest := destHeader[idx+3:]
		slashIdx := strings.Index(rest, "/")
		if slashIdx >= 0 {
			destPath = rest[slashIdx:]
		}
	}

	// 去掉 URI 前缀，转换为文件系统路径
	rel, ok := s.resolvePath(destPath)
	if !ok {
		http.Error(w, "Invalid Destination", http.StatusBadRequest)
		return ""
	}
	_ = ok // rel 为空表示根目录（合法），继续处理

	return filepath.Join(s.cfg.ServePath, filepath.FromSlash(rel))
}

// copyFile 复制单个文件。
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = copyReader(in, out)
	return err
}

// copyReader 是 io.Copy 的包装，避免循环 import。
func copyReader(r interface{ Read([]byte) (int, error) }, w interface{ Write([]byte) (int, error) }) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			written, werr := w.Write(buf[:n])
			total += int64(written)
			if werr != nil {
				return total, werr
			}
		}
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return total, err
		}
	}
	return total, nil
}
