// 本文件实现文件操作相关的 HTTP 处理函数：
//   - handleSendFile：文件下载（含 Range/ETag/Cache）
//   - handleUpload：文件上传（PUT + PATCH 断点续传）
//   - handleDelete：文件/目录删除
//   - handleHashFile：SHA256 hash 查询
//   - handleZipDir：ZIP 压缩下载（流式）
package handler

import (
	"archive/zip"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xmengnet/dufs/utils"
)

// handleSendFile 将文件内容发送给客户端。
// 支持 ETag、Last-Modified、Range 断点续传、HEAD 请求。
// 对应 Rust 的 handle_send_file。
func (s *Server) handleSendFile(w http.ResponseWriter, r *http.Request, filePath string) {
	fi, err := os.Stat(filePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// ---- ETag 和 Last-Modified ----
	etag := fileETag(fi)
	lastMod := fi.ModTime()

	// 条件请求处理（304 Not Modified / 412 Precondition Failed）
	if checkPreconditions(w, r, etag, lastMod) {
		return
	}

	// 设置响应头
	contentType := utils.DetectContentType(filePath)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", lastMod.UTC().Format(http.TimeFormat))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", "no-cache")

	// 设置 Content-Disposition（强制下载二进制，文本内联）
	name := filepath.Base(filePath)
	if isInlineContentType(contentType) {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, name))
	} else {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	}

	size := fi.Size()

	// ---- Range 请求处理 ----
	rangeHeader := r.Header.Get("Range")
	if rangeHeader != "" {
		// 检查 If-Range（ETag 或 Last-Modified）
		ifRange := r.Header.Get("If-Range")
		useRange := ifRange == "" || ifRange == etag ||
			parseHTTPTime(ifRange).Equal(lastMod.UTC().Truncate(time.Second))

		if useRange {
			ranges := utils.ParseRange(rangeHeader, uint64(size))
			if ranges == nil {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", size))
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			if len(ranges) == 1 {
				servePartialContent(w, r, filePath, size, ranges[0])
				return
			}
			// 多 Range：multipart/byteranges（少见，简单处理）
			serveMultiRangeContent(w, r, filePath, size, contentType, ranges)
			return
		}
	}

	// ---- 全文件传输 ----
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if r.Method == http.MethodHead {
		return
	}
	http.ServeContent(w, r, name, lastMod, mustOpenFile(filePath))
}

// servePartialContent 处理单段 Range 请求（206 Partial Content）。
func servePartialContent(w http.ResponseWriter, r *http.Request, filePath string, totalSize int64, rng [2]uint64) {
	start, end := int64(rng[0]), int64(rng[1])
	rangeSize := end - start + 1

	f, err := os.Open(filePath)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	if _, err := f.Seek(start, io.SeekStart); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, totalSize))
	w.Header().Set("Content-Length", strconv.FormatInt(rangeSize, 10))
	w.WriteHeader(http.StatusPartialContent)

	if r.Method != http.MethodHead {
		io.CopyN(w, f, rangeSize)
	}
}

// serveMultiRangeContent 处理多段 Range 请求（206 multipart/byteranges）。
func serveMultiRangeContent(w http.ResponseWriter, r *http.Request, filePath string, totalSize int64, contentType string, ranges [][2]uint64) {
	boundary := fmt.Sprintf("%x", md5.Sum([]byte(filePath+strconv.FormatInt(time.Now().UnixNano(), 10))))
	w.Header().Set("Content-Type", "multipart/byteranges; boundary="+boundary)
	w.WriteHeader(http.StatusPartialContent)

	if r.Method == http.MethodHead {
		return
	}

	f, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer f.Close()

	for _, rng := range ranges {
		start, end := int64(rng[0]), int64(rng[1])
		fmt.Fprintf(w, "--%s\r\nContent-Type: %s\r\nContent-Range: bytes %d-%d/%d\r\n\r\n",
			boundary, contentType, start, end, totalSize)
		f.Seek(start, io.SeekStart)
		io.CopyN(w, f, end-start+1)
		fmt.Fprint(w, "\r\n")
	}
	fmt.Fprintf(w, "--%s--\r\n", boundary)
}

// handleUpload 处理文件上传（PUT = 全量覆盖，PATCH = 断点续传追加）。
// offset == nil 表示全量写入（PUT），否则从 offset 位置追加写入（PATCH）。
// 对应 Rust 的 handle_upload。
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, filePath string, offset *uint64) {
	// 确保父目录存在
	if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
		http.Error(w, "Failed to create directory: "+err.Error(), http.StatusInternalServerError)
		return
	}

	var f *os.File
	var err error
	var statusCode int

	if offset == nil {
		// PUT：新建或覆盖
		f, err = os.Create(filePath)
		statusCode = http.StatusCreated
	} else {
		currentSize := *offset
		fi, statErr := os.Stat(filePath)
		if statErr == nil {
			currentSize = uint64(fi.Size())
		}
		if *offset == currentSize {
			// 追加
			f, err = os.OpenFile(filePath, os.O_WRONLY|os.O_APPEND, 0644)
		} else {
			// 从指定偏移写入
			f, err = os.OpenFile(filePath, os.O_WRONLY, 0644)
			if err == nil {
				_, err = f.Seek(int64(*offset), io.SeekStart)
			}
		}
		statusCode = http.StatusNoContent
	}

	if err != nil {
		http.Error(w, "Failed to open file: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()

	written, copyErr := io.Copy(f, r.Body)

	if copyErr != nil {
		// 上传失败，小文件（<20MB）直接删除，大文件保留支持断点续传
		if offset == nil {
			fi, _ := os.Stat(filePath)
			if fi == nil || fi.Size() < resumeUploadMinSize {
				os.Remove(filePath)
			}
		}
		http.Error(w, "Upload failed: "+copyErr.Error(), http.StatusInternalServerError)
		return
	}
	_ = written

	w.WriteHeader(statusCode)
}

// handleDelete 处理文件/目录删除（DELETE 方法）。
// 对应 Rust 的 handle_delete。
func (s *Server) handleDelete(w http.ResponseWriter, filePath string, isDir bool) {
	var err error
	if isDir {
		err = os.RemoveAll(filePath)
	} else {
		err = os.Remove(filePath)
	}
	if err != nil {
		http.Error(w, "Delete failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleHashFile 计算文件 SHA256 并返回十六进制字符串。
// 对应 Rust 的 handle_hash_file。
func (s *Server) handleHashFile(w http.ResponseWriter, r *http.Request, filePath string, headOnly bool) {
	hash, err := utils.SHA256File(filePath)
	if err != nil {
		http.Error(w, "Failed to compute hash: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(hash)))
	if headOnly {
		return
	}
	fmt.Fprint(w, hash)
}

// handleZipDir 将目录以 ZIP 格式流式发送给客户端（边压缩边传输）。
// 对应 Rust 的 handle_zip_dir，使用 io.Pipe 实现流式 ZIP。
func (s *Server) handleZipDir(w http.ResponseWriter, r *http.Request, dirPath string, headOnly bool, accessPaths interface{}) {
	name := filepath.Base(dirPath)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.zip"`, name))
	w.Header().Set("Content-Type", "application/zip")

	if headOnly {
		return
	}

	// io.Pipe 实现流式 ZIP：goroutine 向 pw 写入，HTTP 从 pr 读取
	pr, pw := io.Pipe()

	go func() {
		zw := zip.NewWriter(pw)
		err := s.walkAndZip(zw, dirPath, dirPath)
		zw.Close()
		pw.CloseWithError(err)
	}()

	// 检查客户端是否已断开（优雅处理）
	ctx := r.Context()
	go func() {
		<-ctx.Done()
		pr.CloseWithError(context.Canceled)
	}()

	io.Copy(w, pr)
}

// walkAndZip 递归遍历目录并将文件写入 zip.Writer。
func (s *Server) walkAndZip(zw *zip.Writer, baseDir, currentDir string) error {
	entries, err := os.ReadDir(currentDir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		name := entry.Name()

		// 过滤隐藏文件
		if utils.IsHidden(name, s.cfg.Hidden) {
			continue
		}

		fullPath := filepath.Join(currentDir, name)
		rel, _ := filepath.Rel(baseDir, fullPath)
		zipPath := filepath.ToSlash(rel)

		if entry.IsDir() {
			// 目录：递归
			if err := s.walkAndZip(zw, baseDir, fullPath); err != nil {
				return err
			}
		} else {
			// 文件：写入 ZIP
			fi, err := entry.Info()
			if err != nil {
				continue
			}
			header := &zip.FileHeader{
				Name:               zipPath,
				Method:             zipCompressionMethod(s.cfg.Compress),
				Modified:           fi.ModTime(),
				UncompressedSize64: uint64(fi.Size()),
			}
			fw, err := zw.CreateHeader(header)
			if err != nil {
				return err
			}
			f, err := os.Open(fullPath)
			if err != nil {
				continue
			}
			_, copyErr := io.Copy(fw, f)
			f.Close()
			if copyErr != nil {
				return copyErr
			}
		}
	}
	return nil
}

// zipCompressionMethod 将配置中的压缩级别转换为 zip.Method。
func zipCompressionMethod(level string) uint16 {
	switch level {
	case "none":
		return zip.Store
	default: // low / medium / high 都用 Deflate（Go 标准库仅支持两种级别）
		return zip.Deflate
	}
}

// ---- 辅助函数 ----

// fileETag 根据文件大小和修改时间生成 ETag。
func fileETag(fi fs.FileInfo) string {
	s := fmt.Sprintf("%d-%d", fi.Size(), fi.ModTime().UnixNano())
	h := md5.Sum([]byte(s))
	return `"` + hex.EncodeToString(h[:]) + `"`
}

// checkPreconditions 处理条件请求头（If-None-Match、If-Modified-Since 等）。
// 若需提前返回（304/412），写入响应并返回 true。
func checkPreconditions(w http.ResponseWriter, r *http.Request, etag string, lastMod time.Time) bool {
	// If-None-Match（304 Not Modified）
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		if inm == etag || inm == "*" {
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	// If-Modified-Since（304 Not Modified）
	if ims := r.Header.Get("If-Modified-Since"); ims != "" {
		t := parseHTTPTime(ims)
		if !t.IsZero() && !lastMod.After(t) {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	return false
}

// parseHTTPTime 解析 HTTP 时间格式（如 RFC 1123）。
func parseHTTPTime(s string) time.Time {
	t, _ := http.ParseTime(s)
	return t
}

// mustOpenFile 打开文件，忽略错误（仅在确认文件存在时使用）。
func mustOpenFile(path string) *os.File {
	f, _ := os.Open(path)
	return f
}

// isInlineContentType 判断内容类型是否应内联显示（而非强制下载）。
func isInlineContentType(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.HasPrefix(ct, "text/") ||
		strings.HasPrefix(ct, "image/") ||
		strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") ||
		ct == "application/pdf" ||
		ct == "application/json" ||
		ct == "application/javascript" ||
		ct == "application/xml"
}
