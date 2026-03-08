package handler

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/xmengnet/dufs/auth"
	"github.com/xmengnet/dufs/config"
)

// BenchmarkListDir_JSON 测试核心热路径：对于目录携带几百个小文件的反解 QPS (也是文件搜寻耗时的痛点)
func BenchmarkListDir_JSON(b *testing.B) {
	tmpDir := b.TempDir()

	// 初始化一个含有 500 个碎小文件的压测目录
	targetDir := filepath.Join(tmpDir, "loadtest")
	os.MkdirAll(targetDir, 0755)

	for i := 0; i < 500; i++ {
		filePath := filepath.Join(targetDir, fmt.Sprintf("file_%03d.txt", i))
		_ = os.WriteFile(filePath, []byte("data"), 0644)
	}

	cfg := config.Default()
	cfg.ServePath = tmpDir
	ac, _ := auth.NewAccessControl(nil)
	s, _ := New(cfg, ac, context.Background())

	// 指向包含 500 个文件的目录并要求输出 json（用于检验遍历算法性能与内存逃逸量）
	req := httptest.NewRequest("GET", "/loadtest/?json", nil)
	
	// 重置压测耗时，开启内存观测
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		// 不 assert 防止影响压测，仅做耗时采集
		_ = rr.Code
	}
}

// BenchmarkListDir_Search 测试模糊搜索海明距离/正则/Glob 等逻辑在查询阶段性能
func BenchmarkListDir_Search(b *testing.B) {
	tmpDir := b.TempDir()

	// 初始化具有一定深度的庞大层级，以及包含关键字的文件
	targetDir := filepath.Join(tmpDir, "deeptest")
	os.MkdirAll(filepath.Join(targetDir, "level1", "level2", "level3"), 0755)

	for i := 0; i < 100; i++ {
		fPath := filepath.Join(targetDir, "level1", fmt.Sprintf("target_%03d.txt", i))
		_ = os.WriteFile(fPath, []byte(""), 0644)
	}
	os.WriteFile(filepath.Join(targetDir, "level1", "level2", "level3", "hidden_target_jackpot.txt"), []byte(""), 0644)

	cfg := config.Default()
	cfg.ServePath = tmpDir
	cfg.AllowSearch = true
	ac, _ := auth.NewAccessControl(nil)
	s, _ := New(cfg, ac, context.Background())

	// 我们对需要大量正则寻址并且下钻深层目录的接口打压测
	req := httptest.NewRequest("GET", "/deeptest?q=target", nil)
	
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
	}
}
