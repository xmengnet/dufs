# Dufs Go 重写进度与下阶段计划 (REWRITE_PROGRESS.md)

**当前进度**: 阶段一～四业务逻辑重写完成 ✅ -> **阶段五：测试 + 收尾**

此文件记录了自重写项目以来的完成状态及下一步所需补足的工作。当下一次继续开发时，可以参照此清单进行查漏补缺和系统性测试。

---

## ✅ 已完成的阶段与功能点

### 阶段一：项目骨架 + HTTP 框架 + CLI + 静态文件服务
- 初始化 Go 模块与基本包依赖
- 核心配置解析 (`config.go`): CLI 参数、YAML、环境变量、路径处理
- **[重要修复]**: 单行字符串数组解析（WeaklyTypedInput）与双重绑定地址（ZeroFields覆盖）问题
- 服务器脚手架 (`main.go`): 多地址绑定、TLS、Unix Socket、信号处理、 graceful shutdown
- 静态资源内含 (embed HTML/JS/CSS) 及自定义 HTTP 日志格式中间件

### 阶段二：文件浏览 + 上传下载 + 断点续传
- 支持大文件断点续传 (HTTP GET `Range` / PATCH `X-Update-Range`)
- 常见方法和扩展需求：ETag、Cache-Control 分析
- 列表渲染 JSON (`/?json`) 数据结构兼容：与完整 HTML 模板复用同一套反序列化模型
- 特殊功能：流式 ZIP 压缩包下载 (`/?zip`) 和后端递归文件搜索 (`/?q=keyword`)

### 阶段三：认证系统 + 访问控制
- 权限树 (`AccessPaths`): 依据路径进行动态权限约束 (ReadOnly, ReadWrite, IndexOnly)
- Auth 模块支持 Basic 认证和 Digest 认证
- **[重要修复]**: 引入 `tredoe/osutil/user/crypt/sha512_crypt`，补齐对 Linux 原生 `$6$` 哈希密码验证
- WebDAV 与浏览器适配：特殊路由 (CHECKAUTH / LOGOUT / tokengen) 与 Ed25519 Token

### 阶段四：WebDAV + 高级功能补充
- HTTP 标准外的 WebDAV 请求封装（PROPFIND、MKCOL、COPY、MOVE、LOCK/UNLOCK、PROPPATCH）
- 测试不同自定义模板 `assets` 注入覆盖逻辑

---

## 🏃 下阶段计划：阶段五 (测试与收尾)

目前主链路均已工作正常。接下来的工作集中在小细节对齐和全面测试：

### 1. 待补齐的边缘特性 (Code Changes)

- [ ] **Shell Completions (自动补全命令)**: 原版 Rust 提供 `--completions` 生成 shell 补全，在 Go 版中可接入 Cobra 提供的 `GenBashCompletion` / `GenZshCompletion`。
- [ ] **noscript 降级处理**: `server.go` 和原版 HTML 中对 `?noscript` 的处理还未实现。要在 `dir.go` 加上响应无 JS 环境下返回简单纯 HTML `<ul><li>` 的逻辑。

### 2. 测试与验证方案

由于本项目是按照目标行为 1:1 重写，验证质量的最有效方法是 API 测试与性能对比测试。

- [ ] **HTTP 接口自动化测试**: 利用 Go 的 `net/http/httptest` 进行接口层面验证，重点测试访问控制（允许/拒绝上传/删除）、文件操作的大文件分块、流式压缩，及 WebDAV 核心 XML 结构测试。
- [ ] **原版兼容性测试**: 在各个常用操作系统的原生文件管理器中（如 Windows 的“映射网络驱动器”、macOS 的“连接服务器”），挂载本项目的 WebDAV 查看是否交互正常。
- [ ] **性能基准测试 (Benchmark)**: 用相同的测试工具压测 Go 本地构建版与公开下载的 Rust 版本，观察如响应耗时、连接吞吐量和并发内存的使用情况。
- [ ] **Docker 镜像与发布脚本**: 编写 `Dockerfile` 并优化最终镜像大小，撰写编译和使用相关的 README.md 文档更新。
