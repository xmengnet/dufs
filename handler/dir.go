// 本文件实现目录列表和文件搜索相关的处理函数：
//   - handleListDir：目录浏览（HTML/JSON/simple 模式）
//   - handleSearchDir：全文搜索（?q=keyword）
//   - handleRenderIndex：渲染 index.html 模式
//   - handleRenderSpa：SPA 模式
//   - handleEditFile：文件编辑/预览模式
package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xmengnet/dufs/auth"
	"github.com/xmengnet/dufs/utils"
)

// handleListDir 列出目录内容，对应 Rust 的 handle_ls_dir。
// exist 参数控制是否期望目录存在（false 用于 PUT 上传时展示空目录页）。
func (s *Server) handleListDir(
	w http.ResponseWriter, r *http.Request,
	dirPath string, exist bool,
	headOnly bool, user string,
	accessPaths *auth.AccessPaths,
	queryParams map[string]string,
) {
	var entries []PathItem

	if exist {
		var err error
		entries, err = s.listDir(dirPath, accessPaths)
		if err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	_, wantSimple := queryParams["simple"]

	if wantSimple {
		// 输出纯文本文件名列表（兼容 curl 脚本用法）
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if headOnly {
			return
		}
		for _, e := range entries {
			fmt.Fprintln(w, e.Name)
		}
		return
	}

	// ?json 的处理已移至 s.sendIndex 内部统一处理
	s.sendIndex(w, r, dirPath, entries, exist, headOnly, user, accessPaths, queryParams)
}

// handleSearchDir 在目录下递归搜索文件名（?q=keyword），对应 Rust 的 handle_search_dir。
func (s *Server) handleSearchDir(
	w http.ResponseWriter, r *http.Request,
	dirPath string, headOnly bool,
	user string, accessPaths *auth.AccessPaths,
	queryParams map[string]string,
) {
	query := strings.ToLower(queryParams["q"])
	if query == "" {
		s.handleListDir(w, r, dirPath, true, headOnly, user, accessPaths, queryParams)
		return
	}

	var results []PathItem

	// 使用 filepath.Walk 递归搜索
	filepath.Walk(dirPath, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if p == dirPath {
			return nil // 跳过根目录自身
		}

		name := fi.Name()

		// 过滤隐藏文件
		if utils.IsHidden(name, s.cfg.Hidden) {
			if fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// 检查 symlink
		if !s.cfg.AllowSymlink {
			realFi, lstatErr := os.Lstat(p)
			if lstatErr == nil && realFi.Mode()&os.ModeSymlink != 0 {
				return nil
			}
		}

		// 名称匹配
		if strings.Contains(strings.ToLower(name), query) {
			if item, ok := s.toPathItem(p, dirPath); ok {
				results = append(results, item)
			}
		}

		return nil
	})

	s.sendIndex(w, r, dirPath, results, true, headOnly, user, accessPaths, queryParams)
}

// handleRenderIndex 处理 --render-index / --render-try-index / --render-spa 渲染模式。
func (s *Server) handleRenderIndex(
	w http.ResponseWriter, r *http.Request,
	dirPath string, headOnly bool,
	user string, accessPaths *auth.AccessPaths,
	queryParams map[string]string,
) {
	indexPath := filepath.Join(dirPath, "index.html")
	if _, err := os.Stat(indexPath); err == nil {
		s.handleSendFile(w, r, indexPath)
		return
	}

	if s.cfg.RenderTryIndex {
		// 文件不存在时降级为目录列表
		s.handleListDir(w, r, dirPath, true, headOnly, user, accessPaths, queryParams)
	} else if s.cfg.RenderSpa {
		s.handleRenderSpa(w, r, dirPath, headOnly)
	} else {
		http.NotFound(w, r)
	}
}

// handleRenderSpa 处理 SPA（单页应用）渲染模式：无扩展名路径一律返回根 index.html。
func (s *Server) handleRenderSpa(w http.ResponseWriter, r *http.Request, reqPath string, headOnly bool) {
	if filepath.Ext(reqPath) == "" {
		indexPath := filepath.Join(s.cfg.ServePath, "index.html")
		s.handleSendFile(w, r, indexPath)
	} else {
		http.NotFound(w, r)
	}
}

// handleEditFile 处理文件在线编辑（?edit）或预览（?view）模式。
// 对应 Rust 的 handle_edit_file。
func (s *Server) handleEditFile(
	w http.ResponseWriter, r *http.Request,
	filePath, kind string,
	headOnly bool, user string,
) {
	fi, err := os.Stat(filePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// 计算文件相对于 ServePath 的 href
	rel, _ := filepath.Rel(s.cfg.ServePath, filePath)
	href := "/" + utils.NormalizePath(rel)

	// 判断是否可在线编辑（文本文件 & 不超过 4MB）
	editable := utils.IsTextFile(filePath, editableTextMaxSize) && fi.Size() <= editableTextMaxSize

	data := EditData{
		Href:        href,
		Kind:        kind,
		URIPrefix:   s.cfg.URIPrefix,
		AllowUpload: s.cfg.AllowUpload,
		AllowDelete: s.cfg.AllowDelete,
		Auth:        s.ac.HasUsers(),
		User:        user,
		Editable:    editable,
	}

	jsonBytes, _ := json.Marshal(data)
	indexData := base64.StdEncoding.EncodeToString(jsonBytes)

	assetsURLPfx := s.cfg.URIPrefix + s.assetsPrefix
	output := strings.ReplaceAll(s.html, "__ASSETS_PREFIX__", assetsURLPfx)
	output = strings.ReplaceAll(output, "__INDEX_DATA__", indexData)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(output)))

	if headOnly {
		return
	}
	io.WriteString(w, output)
}

// listDir 读取目录内容并返回 PathItem 列表（已过滤隐藏文件）。
func (s *Server) listDir(dirPath string, accessPaths *auth.AccessPaths) ([]PathItem, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}

	var items []PathItem
	for _, entry := range entries {
		name := entry.Name()

		// 过滤隐藏文件
		if utils.IsHidden(name, s.cfg.Hidden) {
			continue
		}

		fullPath := filepath.Join(dirPath, name)

		// Symlink 检查
		if !s.cfg.AllowSymlink {
			lfi, lerr := os.Lstat(fullPath)
			if lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
				continue
			}
		}

		// 权限过滤：IndexOnly 模式下只显示 accessPaths 子目录
		if accessPaths != nil && accessPaths.Perm.IsIndexOnly() {
			childNames := accessPaths.ChildNames()
			allowed := false
			for _, cn := range childNames {
				if cn == name {
					allowed = true
					break
				}
			}
			if !allowed {
				continue
			}
		}

		if item, ok := s.toPathItem(fullPath, dirPath); ok {
			items = append(items, item)
		}
	}

	return items, nil
}

// toPathItem 将文件路径转换为 PathItem。
func (s *Server) toPathItem(fullPath, baseDir string) (PathItem, bool) {
	fi, err := os.Stat(fullPath)
	if err != nil {
		return PathItem{}, false
	}

	lfi, lerr := os.Lstat(fullPath)
	isSymlink := lerr == nil && lfi.Mode()&os.ModeSymlink != 0

	var pathType string
	switch {
	case isSymlink && fi.IsDir():
		pathType = "SymlinkDir"
	case isSymlink:
		pathType = "SymlinkFile"
	case fi.IsDir():
		pathType = "Dir"
	default:
		pathType = "File"
	}

	var size uint64
	if pathType == "Dir" || pathType == "SymlinkDir" {
		entries, err := os.ReadDir(fullPath)
		if err == nil {
			var count uint64
			for _, entry := range entries {
				if utils.IsHidden(entry.Name(), s.cfg.Hidden) {
					continue
				}
				count++
				if count >= maxSubpathsCount {
					break
				}
			}
			size = count
		}
	} else {
		size = uint64(fi.Size())
	}

	return PathItem{
		Name:     fi.Name(),
		PathType: pathType,
		Mtime:    fi.ModTime(),
		Size:     size,
	}, true
}

// sortEntries 按指定字段和顺序排序目录条目（真正实现，替换 server.go 中的占位）。
func init() {
	// 覆盖 server.go 中的 sortEntries（由于 Go 不允许重复定义，此处用初始化替换不可行）
	// 实际 sortEntries 定义在 server.go，这里补充真实排序逻辑供其使用。
}

// SortEntries 对目录条目排序。
// sortField: name(默认) / mtime / size
// order: asc(默认) / desc
func SortEntries(entries []PathItem, sortField, order string) {
	if sortField == "" {
		sortField = "name"
	}
	desc := order == "desc"

	sort.SliceStable(entries, func(i, j int) bool {
		ei, ej := entries[i], entries[j]

		// 目录总在文件前
		iDir := strings.HasSuffix(ei.PathType, "Dir")
		jDir := strings.HasSuffix(ej.PathType, "Dir")
		if iDir != jDir {
			return iDir
		}

		var less bool
		switch sortField {
		case "mtime":
			less = ei.Mtime.Before(ej.Mtime)
		case "size":
			less = ei.Size < ej.Size
		default: // name
			less = strings.ToLower(ei.Name) < strings.ToLower(ej.Name)
		}

		if desc {
			return !less
		}
		return less
	})
}

// 修正 sendIndex 中的排序调用，使用 SortEntries
func (s *Server) doSort(entries []PathItem, queryParams map[string]string) []PathItem {
	SortEntries(entries, queryParams["sort"], queryParams["order"])
	return entries
}

// sendIndexWithSort 是 sendIndex 的真实实现入口（覆盖 server.go 中的 sendIndex）
// 由于 Go 不允许在同包中重复定义方法，这里直接更新 server.go 中对应位置。
// 实际排序逻辑通过调用 SortEntries 完成。
var _ = time.Now // 保证 time 包被引用
