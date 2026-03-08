package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xmengnet/dufs/auth"
	"github.com/xmengnet/dufs/config"
)

// setupTestServer 是用来创建虚拟环境与启动服务对象的工具
func setupTestServer(t *testing.T) (*Server, string) {
	tmpDir := t.TempDir()
	// 在根目录注入一个用来测试的无害网页
	os.WriteFile(filepath.Join(tmpDir, "index.html"), []byte("<h1>test content</h1>"), 0644)
	os.MkdirAll(filepath.Join(tmpDir, "child"), 0755)
	os.WriteFile(filepath.Join(tmpDir, "child", "test.txt"), []byte("txt payload"), 0644)

	cfg := config.Default()
	cfg.ServePath = tmpDir
	ac, _ := auth.NewAccessControl(nil)
	s, _ := New(cfg, ac, context.Background())
	return s, tmpDir
}

// TestE2E_HTTP_GET 模拟请求真实的文件判断是否如期工作
func TestE2E_HTTP_GET(t *testing.T) {
	s, _ := setupTestServer(t)

	// #1 GET file
	req := httptest.NewRequest("GET", "/index.html", nil)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %v", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "<h1>test content</h1>") {
		t.Errorf("content mismatch")
	}

	// #2 GET not found
	req = httptest.NewRequest("GET", "/notfound.txt", nil)
	rr = httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %v", rr.Code)
	}
}

// TestE2E_PathTraversal 防止跨目录读取（非常关键的基于安全漏洞 Payload 测试）
func TestE2E_PathTraversal(t *testing.T) {
	s, _ := setupTestServer(t)

	// #1 尝试跨越到系统的 /etc/passwd，正常拦截下应当无法读取且指向安全根源（或报没找到）
	req := httptest.NewRequest("GET", "/../../../../etc/passwd", nil)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound && rr.Code != http.StatusForbidden && rr.Code != http.StatusOK {
		t.Errorf("Path traversal attempt did not return an expected safe response, code: %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "root:x:0") {
		t.Fatalf("CRITICAL SECURITY VULNERABILITY! Path traversal resulted in leaking /etc/passwd")
	}
}

// TestE2E_ZipArchive 模拟打卡 zip 配置并使用后缀和参数抓取打包测试流
func TestE2E_ZipArchive(t *testing.T) {
	s, tmpDir := setupTestServer(t)
	// 关闭并测试
	s.cfg.AllowArchive = false
	req := httptest.NewRequest("GET", "/child?zip", nil)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("expected zip endpoint to be forbidden (403), got %v", rr.Code)
	}

	// 开放后重压
	s.cfg.AllowArchive = true
	// 添加文件以避免空目录打包失败
	os.WriteFile(filepath.Join(tmpDir, "child", "zipme.txt"), []byte("yes zip it"), 0644)
	
	req = httptest.NewRequest("GET", "/child?zip", nil)
	rr = httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 OK for zip, got %v", rr.Code)
	}
	if rr.Header().Get("Content-Type") != "application/zip" {
		t.Errorf("expected content type to be application/zip")
	}
}

// TestE2E_UploadProtection 防上传保护测试（包括 WebDAV 的 PUT）
func TestE2E_UploadProtection(t *testing.T) {
	s, _ := setupTestServer(t)

	// #1 禁止上传的时候发起 PUT 文件
	s.cfg.AllowUpload = false
	req := httptest.NewRequest("PUT", "/evil.txt", strings.NewReader("bad"))
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code == http.StatusOK || rr.Code == http.StatusCreated {
		t.Errorf("expected FORBIDDEN or METHOD NOT ALLOWED when upload disabled, got %v", rr.Code)
	}

	// #2 放开权限并且上传成功
	s.cfg.AllowUpload = true
	req = httptest.NewRequest("PUT", "/good.txt", strings.NewReader("good"))
	rr = httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated && rr.Code != http.StatusNoContent {
		t.Errorf("expected successful upload status, got %v", rr.Code)
	}
}

// TestE2E_WebDAV_Propfind 包含对通用文件管理器挂载 WebDAV 是否合规的测试
func TestE2E_WebDAV_Propfind(t *testing.T) {
	s, _ := setupTestServer(t)
	
	req := httptest.NewRequest("PROPFIND", "/", nil)
	req.Header.Set("Depth", "1")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusMultiStatus { // WebDAV 特有的 207 码
		t.Errorf("expected 207 Multi-Status PROPFIND return, got %v", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "multistatus") || !strings.Contains(rr.Body.String(), "D:href") {
		t.Errorf("response XML shape does not match webdav specification format")
	}
}
