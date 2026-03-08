// dufs Go 版本主入口程序。
// 对应 Rust 版本的 main.rs。
//
// 负责：
//   - CLI 参数解析（使用 cobra）
//   - 配置加载和验证
//   - 初始化认证系统
//   - 启动 HTTP 服务器（支持多地址绑定、TLS、Unix Socket）
//   - 优雅停止（监听 SIGINT/SIGTERM）
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	// embed 内嵌前端资源
	_ "embed"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/xmengnet/dufs/auth"
	"github.com/xmengnet/dufs/config"
	"github.com/xmengnet/dufs/handler"
	"github.com/xmengnet/dufs/middleware"
)

// 通过 go:embed 在编译期将 assets/ 中的前端文件内嵌到二进制。
// 对应 Rust 版本的 include_str! / include_bytes!。

//go:embed assets/index.html
var indexHTML string

//go:embed assets/index.css
var indexCSS string

//go:embed assets/index.js
var indexJS string

//go:embed assets/favicon.ico
var faviconICO []byte

func main() {
	// 将内嵌资源注入 handler 包（避免循环依赖）
	handler.IndexHTML = indexHTML
	handler.IndexCSS = indexCSS
	handler.IndexJS = indexJS
	handler.FaviconICO = faviconICO

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// rootCmd 是 cobra 根命令。
var rootCmd = &cobra.Command{
	Use:   "dufs [serve-path]",
	Short: "Dufs is a distinctive utility file server",
	Long:  "Dufs is a distinctive utility file server - https://github.com/xmengnet/dufs",
	Args:  cobra.MaximumNArgs(1),
	RunE:  run,
}

func init() {
	// 绑定所有 CLI 标志，对应 Rust clap 的 Arg 定义
	f := rootCmd.Flags()
	f.StringP("config", "c", "", "Specify configuration file")
	f.StringSliceP("bind", "b", nil, "Specify bind address or unix socket")
	f.Uint16P("port", "p", 5000, "Specify port to listen on")
	f.String("path-prefix", "", "Specify a path prefix")
	f.StringSlice("hidden", nil, "Hide paths from directory listings, e.g. tmp,*.log,*.lock")
	f.StringArrayP("auth", "a", nil, "Add auth rules, e.g. user:pass@/dir1:rw,/dir2")
	f.BoolP("allow-all", "A", false, "Allow all operations")
	f.Bool("allow-upload", false, "Allow upload files/folders")
	f.Bool("allow-delete", false, "Allow delete files/folders")
	f.Bool("allow-search", false, "Allow search files/folders")
	f.Bool("allow-symlink", false, "Allow symlink to files/folders outside root directory")
	f.Bool("allow-archive", false, "Allow download folders as archive file")
	f.Bool("allow-hash", false, "Allow ?hash query to get file sha256 hash")
	f.Bool("enable-cors", false, "Enable CORS, sets Access-Control-Allow-Origin: *")
	f.Bool("render-index", false, "Serve index.html when requesting a directory")
	f.Bool("render-try-index", false, "Serve index.html or fallback to directory listing")
	f.Bool("render-spa", false, "Serve SPA (Single Page Application)")
	f.String("assets", "", "Set the path to the assets directory for overriding the built-in assets")
	f.String("log-format", `$remote_addr "$request" $status`, "Customize http log format")
	f.String("log-file", "", "Specify the file to save logs to, other than stdout/stderr")
	f.String("compress", "low", "Set zip compress level [none|low|medium|high]")
	f.String("tls-cert", "", "Path to an SSL/TLS certificate to serve with HTTPS")
	f.String("tls-key", "", "Path to the SSL/TLS certificate's private key")
	f.String("completions", "", "Print shell completion script for <shell> (bash|zsh|fish|powershell)")


	// 将 CLI 标志绑定到 viper（支持通过环境变量覆盖，前缀 DUFS_）
	viper.SetEnvPrefix("DUFS")
	viper.AutomaticEnv()
	viper.BindPFlags(f)
}

// run 是主执行函数，由 cobra 调度。
func run(cmd *cobra.Command, args []string) error {
	// 0. Shell completions
	if completions, _ := cmd.Flags().GetString("completions"); completions != "" {
		switch completions {
		case "bash":
			cmd.Root().GenBashCompletion(os.Stdout)
		case "zsh":
			cmd.Root().GenZshCompletion(os.Stdout)
		case "fish":
			cmd.Root().GenFishCompletion(os.Stdout, true)
		case "powershell":
			cmd.Root().GenPowerShellCompletionWithDesc(os.Stdout)
		default:
			return fmt.Errorf("unsupported shell: %s", completions)
		}
		os.Exit(0)
	}

	// 1. 构建配置：默认值 → 配置文件 → CLI 参数
	cfg := config.Default()

	// 加载配置文件（如果指定了 -c）
	configFile, _ := cmd.Flags().GetString("config")
	if configFile != "" {
		if err := config.LoadFile(configFile, cfg); err != nil {
			return err
		}
	}

	// 将 CLI 标志合并到配置（CLI 优先级最高）
	mergeFlags(cmd, cfg, args)

	// 2. 验证和规范化配置
	if err := config.Parse(cfg); err != nil {
		return err
	}

	// 3. 初始化认证系统
	ac, err := auth.NewAccessControl(cfg.Auth)
	if err != nil {
		return fmt.Errorf("认证规则解析失败: %w", err)
	}

	// 4. 初始化日志中间件
	logger, err := middleware.NewLogger(cfg.LogFormat, cfg.LogFile)
	if err != nil {
		return err
	}

	// 5. 创建请求处理器
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := handler.New(cfg, ac, ctx)
	if err != nil {
		return err
	}

	// 6. 构建 HTTP 处理链：日志中间件 → 业务 handler
	httpHandler := logger.Middleware(srv)

	// 7. 启动监听（可能多个地址）
	var listeners []net.Listener
	var listenURLs []string

	for _, addr := range cfg.Addrs {
		if addr.IsUnix() {
			// Unix Domain Socket
			socketPath := addr.Path
			// @ 前缀 = Linux 抽象命名空间
			if socketPath[0] == '@' {
				socketPath = "\x00" + socketPath[1:]
			} else {
				os.Remove(socketPath) // 先删旧 socket 文件
			}
			ln, err := net.Listen("unix", socketPath)
			if err != nil {
				return fmt.Errorf("绑定 Unix Socket %s 失败: %w", addr.Path, err)
			}
			listeners = append(listeners, ln)
			listenURLs = append(listenURLs, addr.Path)
		} else {
			// TCP
			addrStr := net.JoinHostPort(addr.IP.String(), fmt.Sprintf("%d", cfg.Port))
			ln, err := net.Listen("tcp", addrStr)
			if err != nil {
				return fmt.Errorf("绑定地址 %s 失败: %w", addrStr, err)
			}
			// TLS
			if cfg.TLSCert != "" {
				certificate, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
				if err != nil {
					return fmt.Errorf("加载 TLS 证书失败: %w", err)
				}
				tlsCfg := &tls.Config{
					Certificates: []tls.Certificate{certificate},
					NextProtos:   []string{"h2", "http/1.1"},
				}
				ln = tls.NewListener(ln, tlsCfg)
			}
			listeners = append(listeners, ln)

			// 生成显示 URL
			protocol := "http"
			if cfg.TLSCert != "" {
				protocol = "https"
			}
			listenURLs = append(listenURLs, fmt.Sprintf("%s://%s%s", protocol, addrStr, cfg.URIPrefix))
		}
	}

	// 8. 打印监听地址
	if len(listenURLs) == 1 {
		fmt.Printf("Listening on %s\n", listenURLs[0])
	} else {
		fmt.Println("Listening on:")
		for _, url := range listenURLs {
			fmt.Printf("  %s\n", url)
		}
	}

	// 9. 为每个监听地址启动 goroutine 接受连接
	httpServer := &http.Server{Handler: httpHandler}
	for _, ln := range listeners {
		go func(l net.Listener) {
			if err := httpServer.Serve(l); err != nil && err != http.ErrServerClosed {
				log.Printf("Server error: %v", err)
			}
		}(ln)
	}

	// 10. 监听停止信号（Ctrl+C / SIGTERM），优雅关闭
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	fmt.Println("\nShutting down...")
	cancel()
	httpServer.Shutdown(context.Background())

	return nil
}

// mergeFlags 将 CLI 标志的值合并到 Config 结构。
// 只有用户显式设置的标志才会覆盖配置文件中的值。
func mergeFlags(cmd *cobra.Command, cfg *config.Config, args []string) {
	f := cmd.Flags()

	// serve-path（位置参数）
	if len(args) > 0 {
		cfg.ServePath = args[0]
	}

	if f.Changed("bind") {
		v, _ := f.GetStringSlice("bind")
		cfg.Bind = v
	}
	if f.Changed("port") {
		v, _ := f.GetUint16("port")
		cfg.Port = v
	}
	if f.Changed("path-prefix") {
		v, _ := f.GetString("path-prefix")
		cfg.PathPrefix = v
	}
	if f.Changed("hidden") {
		v, _ := f.GetStringSlice("hidden")
		cfg.Hidden = v
	}
	if f.Changed("auth") {
		v, _ := f.GetStringArray("auth")
		cfg.Auth = v
	}
	if f.Changed("allow-all") {
		v, _ := f.GetBool("allow-all")
		cfg.AllowAll = v
	}
	if f.Changed("allow-upload") || cfg.AllowAll {
		v, _ := f.GetBool("allow-upload")
		cfg.AllowUpload = v || cfg.AllowAll
	}
	if f.Changed("allow-delete") || cfg.AllowAll {
		v, _ := f.GetBool("allow-delete")
		cfg.AllowDelete = v || cfg.AllowAll
	}
	if f.Changed("allow-search") || cfg.AllowAll {
		v, _ := f.GetBool("allow-search")
		cfg.AllowSearch = v || cfg.AllowAll
	}
	if f.Changed("allow-symlink") || cfg.AllowAll {
		v, _ := f.GetBool("allow-symlink")
		cfg.AllowSymlink = v || cfg.AllowAll
	}
	if f.Changed("allow-archive") || cfg.AllowAll {
		v, _ := f.GetBool("allow-archive")
		cfg.AllowArchive = v || cfg.AllowAll
	}
	if f.Changed("allow-hash") || cfg.AllowAll {
		v, _ := f.GetBool("allow-hash")
		cfg.AllowHash = v || cfg.AllowAll
	}
	if f.Changed("enable-cors") {
		v, _ := f.GetBool("enable-cors")
		cfg.EnableCors = v
	}
	if f.Changed("render-index") {
		v, _ := f.GetBool("render-index")
		cfg.RenderIndex = v
	}
	if f.Changed("render-try-index") {
		v, _ := f.GetBool("render-try-index")
		cfg.RenderTryIndex = v
	}
	if f.Changed("render-spa") {
		v, _ := f.GetBool("render-spa")
		cfg.RenderSpa = v
	}
	if f.Changed("assets") {
		v, _ := f.GetString("assets")
		cfg.Assets = v
	}
	if f.Changed("log-format") {
		v, _ := f.GetString("log-format")
		cfg.LogFormat = v
	}
	if f.Changed("log-file") {
		v, _ := f.GetString("log-file")
		cfg.LogFile = v
	}
	if f.Changed("compress") {
		v, _ := f.GetString("compress")
		cfg.Compress = v
	}
	if f.Changed("tls-cert") {
		v, _ := f.GetString("tls-cert")
		cfg.TLSCert = v
	}
	if f.Changed("tls-key") {
		v, _ := f.GetString("tls-key")
		cfg.TLSKey = v
	}
}
