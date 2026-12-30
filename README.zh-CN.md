# A2A-Link

[![CI](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml/badge.svg)](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.7.3-blue.svg)](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.7.3)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

[English](README.md) | **简体中文**

**A2A-Link** 是面向跨设备、跨组织智能体协作的 **Surface-scoped Harness Gateway（面向“面”的确定性网关）**。它不把能力简单包装成狭义静态 Skill RPC，而是将设备自身的硬件底座与可抵达的“面”（受限只读数据面与本机白名单 CLI Agent 执行面）置于确定性硬护栏之下：盲转端到端 HPKE+AAD 加密信封、池化双向认证会话 AEAD（`a2a-session-aead-v1`）、人类唯一主权归属链与在线撤销硬门禁，以及独立极简子进程物理沙箱。

核心冻结协议为 `a2a-protocol/v0.2.1`（`spec/v0.2.1/`：Draft 2020-12 JSON Schema、4 组解耦状态机、93 错误码、28 核心审计事件、82 条一致性测试向量），并配套扩展 Schema `spec/m2/bounded-preauth-v0.2.json`、`spec/surface/surface-descriptor-v0.1.json`、`spec/surface/surface-descriptor-v0.2.json`、`spec/surface/trust-circle-v0.1.json` 与 `spec/surface/sealed-drop-v0.1.json`。

## 核心特性

- **原生 `wss://` 盲转中继 + 高吞吐会话 AEAD 主链路**：出站 `wss://` 无需公网 IP 即可穿透 NAT，默认每 25 秒发送 WebSocket Ping 心跳保活，非 `--once` 模式遇瞬时断连按 `1s..30s` 有界指数退避自动重连；传输层同时支持单包 HPKE+AAD 与池化双向 Ed25519 认证会话 AEAD（`ConnectionPool` + `a2a-session-aead-v1` + `EncryptedOutbox` + `A2RH` 轻路由头），可通过 `a2a-node client` 常驻代理、`call --session` 或 `a2a-mcp` 复用（`hotpath_bench` 实测 **370.3 req/s**，较冷启动短连接提升 **76.3×**）。
- **人类追责归属链与双边界危险操作**：所有副作用可密码学追溯到人类 `principal_id`；A 类 `resource.read` 走轻量快路径；B/C 危险操作强制 16 字段 `OperationDigestInput`（RFC 8785 JCS）锁参、双人类审批（或双组织签名 `BoundedPreAuthorization`）、4 路并发 HTTP(S) 在线撤销查验（支持按组织多 `--revocation-oracle` 路由与 `--with-local-oracle` 单窗口自托管）、PostgreSQL 条件写 Fencing 与权威 `commit_unknown` 恢复。
- **独立极简沙箱二进制 `a2a-surface-worker`**：`a2a-node serve --surface-root <dir>` 自动派生 12 字段签名 `SurfaceDescriptor`（`a2a-surface/v0.1`），支持 `claimed` / `attested` 证明分级与 CLI `--data-scope` / `--attestation-file` / `--attestation-key`，并将文件 `list`/`read` 隔离在零网络、零数据库、零密钥库的独立二进制 `a2a-surface-worker` 内执行（`env_clear()`、根目录 `canonicalize` 防穿越/符号链接/FIFO 逃逸、Linux `RLIMIT_AS`/`RLIMIT_CPU`/`RLIMIT_NOFILE` 硬配额、输出字节与超时强杀）。
- **Orca 式本机 Agent 自动探测与白名单执行（BYOS）**：`a2a-node agents discover` 自动探测本机已装 CLI Agent（`codex`、`agy`、`gemini`、`opencode`、`claude` 及 `custom` 自定义命令）；`agents select` 手动勾选并绑定受控 `--workdir`；`serve --agent` 放行远端受信任节点发起 `{"op":"ask","prompt":"..."}`，直接 `Command::new` 执行（严禁 shell 拼接）、剥离 `A2A_*` 敏感环境变量并强制超时与输出上限。
- **加密密钥库与公钥连续性 Pin**：私钥以 scrypt + ChaCha20-Poly1305 + AAD 原子密文落盘于 `keys/keystore.json`（`0600`），通过环境变量 `$A2A_KEY_PASSPHRASE` / `--passphrase-env` 解锁，支持 `keys migrate`、`keys rotate`、`peers/<org>.pin` 固定与 `KeyRotation` 链校验。
- **一键初始化配对与本机回环控制 API**：`a2a-node setup` 交互/非交互引导、`a2a-node pair create|accept|list|revoke` 短时效签名一次性配对码、`a2a-node peer revoke` 一键断连撤销，以及仅监听 `127.0.0.1`/`::1` 的安全控制 API（`0600` 256-bit Bearer 令牌写入 `control-api.json`、严格 `Host`/`Origin` 防重绑定与防 CSRF、一键暂停与恢复及 SSE 审计流 `/api/v1/audit/stream`）。
- **零依赖内嵌本地控制台（`a2a-node ui`）与独立 Tauri v2 桌面工作台（`apps/desktop`）**：
  - `a2a-node ui` / `serve --ui`：静态资源直接 `include_str!` 编译进 `a2a-node`（零 Electron/Node 运行时、严格 CSP `default-src 'self'`），打开浏览器即可管理节点暂停、SVG 二维码配对、本机能力与实时审计流。
  - `apps/desktop`：基于 **Rust Tauri v2 + Svelte 5 + TypeScript** 打造的空间感桌面安全器物，安装包已内置 `a2a-node`、`a2a-surface-worker` 与 `a2a-mcp` Sidecar（**下载即装、零命令行开箱即联**），采用单行悬浮三段胶囊顶栏（**总览 / 权限 / 审计**，支持 `1`/`2`/`3` 与 `⌘K` 快捷键）、极简端到端连接拓扑主画布与审批聚焦态、统一滑出式毛玻璃详单/设置抽屉、首次 2 步引导与托管节点生命周期清理、`a2a-mcp` 宿主配置一键复制、浅色纸墨/深石墨双主题以及简体中文 / English 实时切换。
- **可控本地算力/GPU 执行面与单次密码学人工审批闸门**：通过 `a2a-node compute` 在 `<state-dir>/compute-surface.json` 显式登记白名单 CPU/GPU/NPU 任务模板（严禁任意 shell 执行，强制类型化参数白名单、绑定工作目录、剥离 `A2A_*` 环境变量与超时/输出配额）；跨节点触发高敏算力或 B/C 操作须经单次密码学绑定票据 `ApprovalTicket`（`x-a2a-link.approval_ticket/v1`，绑定 JCS `request_hash` + 128-bit 一次性 `nonce` + ≤60s TTL，超时/断连严格 fail-closed），支持在 `a2a-node ui`、桌面客户端或 `serve --interactive-approval` 实时放行或拒绝。
- **三圈信任体系、Fail-Closed Per-Peer ACL 与陌生人门铃（`Knock`）**：原生区分 `self_device`（我的设备）、`friend`（朋友）与 `guest`（一次性访客）三圈边界，支持签名限定权限邀请码、按对端精细化面/配额/过期 ACL 与访客单次自动回收；提供零隐私泄露公开名片（`PublicAgentCard`）及默认关闭的反滥用门铃（持久化拉黑静默丢弃、冷却限频、64 条队列上限、机主四向处置）。
- **通用受控操控面 + 内置本地受控出站代理 + 星型 4 节点 Sealed Drop**：通过 `SurfaceDescriptor v0.2` 统一五类标准能力面（`data` / `controlled_agent` / `transfer` / `storage_drop` / `compute`），内置零外部依赖本地出站策略代理（防 SSRF / 防 LAN / 防 DNS Rebinding / 防 Control API 端口访问 + `egress.blocked` 审计）、强制隔离浏览器 Profile 校验与响应凭据确定性脱敏；支持纯星型控制面异步作业与流式 ChaCha20-Poly1305 AEAD 盲投递闭环（`LocalDropStorage` + `NativeHttpTransferEngine`）。
- **跨设备 `a2a-mcp` 网关 & 零依赖 TypeScript SDK**：内置暖态 `PersistentSessionClient` 连接池的 stdio MCP 网关 `a2a-mcp`（默认锁定 `--state-dir`、动态跟随 `node-profile.json` 中继配置，提供 `a2a_ask_peer` / `a2a_list_files` / `a2a_read_file` 高层工具、支持 `circle`/`surface_kind` 过滤及 4 节点星型编排工具 `a2a_operate` / `a2a_drop_create` / `a2a_transfer_run` / `a2a_drop_claim` / `a2a_job_status` / `a2a_job_cancel`），以及基于 Node 22+ 原生能力的 `@a2a-link/sdk` `0.7.3`。

## 安装与 3 分钟快速体验

### 1. 下载桌面客户端安装包或 5 平台预编译 CLI（推荐）

从 [GitHub Releases (`v0.7.3`)](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.7.3) 下载：

- **独立桌面客户端安装程序（Rust Tauri v2 + Svelte 5，已内嵌 `a2a-node` + `a2a-surface-worker` + `a2a-mcp` Sidecar，附 `SHA256SUMS-desktop.txt`）**：
  - **Windows (`x64`)**：`A2A-Link_0.7.3_x64_en-US.msi` / `A2A-Link_0.7.3_x64-setup.exe`
  - **macOS (`arm64`)**：`A2A-Link_0.7.3_aarch64.dmg`
  - **Linux (`x64`)**：`A2A-Link_0.7.3_amd64.AppImage` / `A2A-Link_0.7.3_amd64.deb`
  - **全程零命令行开箱即联**：下载单个桌面安装包即可直接完成首次 2 步引导（设置本地密钥口令 + 选择「本机快速中继」或「跨设备公网中继」），后台自动拉起内置节点进入真实工作台；已初始化设备可直接输口令解锁（并支持启动前切换中继模式），或自动静默接入已在运行的本机 `a2a-node`。
- **5 平台预编译 CLI 归档（`linux-x86_64`、`linux-aarch64`、`windows-x86_64`、`macos-arm64`、`macos-x86_64`，附 `SHA256SUMS.txt`）**：每个压缩包均随附 `a2a-node`、`a2a-mcp`、`a2a-surface-worker`（Windows 为 `.exe`）、`README.md` 与 `LICENSE`：

```bash
tar -xzf a2a-link-v0.7.3-linux-x86_64.tar.gz
export PATH="$PWD/a2a-link-v0.7.3-linux-x86_64:$PATH"
a2a-node --version             # a2a-node 0.7.3 (protocol 0.2.1)
a2a-surface-worker --version   # a2a-surface-worker 0.7.3
```

或在 Linux / macOS / Windows 上直接原生源码构建（无需额外交叉环境变量）：

```bash
cargo build --release --locked -p a2a-node -p a2a-mcp -p a2a-surface-worker
export PATH="$PWD/target/release:$PATH"
```

### 2. 单机 L0 三分钟跑通（免 OIDC / 免 PostgreSQL）

```bash
export A2A_KEY_PASSPHRASE='choose-a-strong-local-passphrase'

# 1) 生成人类身份、加密私钥库（0600）与签名发现卡
a2a-node init --org org-a --principal alice --harness harness-a

# 2) 查看发现卡视图（标注 x-a2a-link.discoveryOnly = true）
a2a-node find --format a2a-agent-card

# 3) 经 LightweightGateway 发起 A 类只读调用（产出签名 TaskReceipt 与审计链）
a2a-node call \
  --capability cap-org-a-harness-a \
  --operation resource.read \
  --resource a2a://org-a.local \
  --params '{"entry_id":"e1"}'

# 4) 校验全部审计事件签名与哈希链
a2a-node audit --verify
```

旧明文 `keys/*.key` 目录迁移及密钥库口令在线轮换：

```bash
a2a-node keys migrate
export A2A_KEY_PASSPHRASE_NEW='choose-another-strong-passphrase'
a2a-node keys rotate --new-passphrase-env A2A_KEY_PASSPHRASE_NEW
```

## 跨节点盲转 Relay、本机 Agent 与只读数据面

生产环境默认强制 `wss://` 与 `https://`；本机测试加 `--allow-insecure-loopback` 时，仅允许 `127.0.0.1` / `[::1]` IP 字面量。

### 双机实操（含单窗口 `--with-local-oracle` 与按组织路由）

```bash
export A2A_KEY_PASSPHRASE='choose-a-strong-local-passphrase'

# 1) 初始化双方节点并交换公钥 Bundle（导入后写入 <state_dir>/peers/<org>.pin）
a2a-node --state-dir /tmp/org-a init --org org-a --principal alice --harness harness-a
a2a-node --state-dir /tmp/org-b init --org org-b --principal bob --harness harness-b
a2a-node --state-dir /tmp/org-a peer export --out /tmp/peer-a.json
a2a-node --state-dir /tmp/org-b peer export --out /tmp/peer-b.json
a2a-node --state-dir /tmp/org-a peer import --file /tmp/peer-b.json
a2a-node --state-dir /tmp/org-b peer import --file /tmp/peer-a.json

# 2) 在 Org B 准备受限只读数据面目录
mkdir -p /tmp/org-b-surface/reports
echo "hello from a2a surface" > /tmp/org-b-surface/reports/summary.txt

# 3) 终端 1：启动无状态盲转 Relay（默认持久化 Pin 到 <state_dir>/relay-pins.json）
a2a-node --state-dir /tmp/relay relay --listen 127.0.0.1:9000

# 4) 终端 2（可选，若用 --with-local-oracle 可省略本终端）：启动独立参考撤销 Oracle
#    （内存态；HTTP 仅用于本机回环联调；未传 --admin-token-env 时管理端点默认关闭）
A2A_ORACLE_ADMIN_TOKEN='choose-an-admin-token' a2a-node --state-dir /tmp/org-a oracle \
  --listen 127.0.0.1:8080 --issuer org-b=/tmp/org-b \
  --admin-token-env A2A_ORACLE_ADMIN_TOKEN
# 撤销/恢复主体或推进 epoch：
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","subject_type":"organization","subject_id":"org-b","revoked":true}' \
#     http://127.0.0.1:8080/revocation/admin/revoke
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","advance":1}' http://127.0.0.1:8080/revocation/admin/epoch

# 5) 终端 3：启动 Org B 面网关（自动定位同级独立二进制 `a2a-surface-worker`）
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 \
  --revocation-oracle http://127.0.0.1:8080/revocation/query \
  --surface-root /tmp/org-b-surface \
  --surface-max-output-bytes 65536 \
  --surface-timeout-ms 1000 \
  --allow-insecure-loopback
# 也可使用 `--with-local-oracle` 在单窗口内托管本组织 loopback Oracle，并可按组织路由外部 Oracle：
#   --with-local-oracle --revocation-oracle org-a=https://oracle-a.example.com/revocation/query
# `serve` 默认每 25 秒发送 WebSocket Ping 心跳保活，并在非 `--once` 模式下按 1s..30s 有界指数退避自动重连。

# 6) 终端 4：查看对端面投影，经盲转 Relay 列目录/读文件并核验双方审计链
a2a-node --state-dir /tmp/org-a find --peers --format a2a-agent-card
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --allow-insecure-loopback \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"list","path":"."}'
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --allow-insecure-loopback \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"read","path":"reports/summary.txt"}'
a2a-node --state-dir /tmp/org-a audit --verify
a2a-node --state-dir /tmp/org-b audit --verify
```

### Orca 式本机 Agent 探测、手动勾选与远程问答

```bash
# 探测本机已装 CLI Agent（codex / agy / gemini / opencode / claude）并手动选择暴露对象与工作目录
a2a-node --state-dir /tmp/org-b agents discover
a2a-node --state-dir /tmp/org-b agents select codex --workdir /tmp/org-b-surface
# 如需登记自定义本机白名单命令（例如 Ollama 或本地封装脚本）：
# a2a-node --state-dir /tmp/org-b agents custom add \
#   --id local-llm --command /usr/local/bin/my-agent --prompt-mode stdin

# 同时开启只读文件面与已勾选的本机 Agent 面
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 \
  --with-local-oracle \
  --surface-root /tmp/org-b-surface \
  --agent selected \
  --agent-timeout-ms 60000 \
  --allow-insecure-loopback

# 远端使用会话 AEAD 发起问答（原始文件留在 Org B 本机，仅返回回答与签名回执）
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --session --allow-insecure-loopback \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"ask","agent":"codex","prompt":"请总结 reports/summary.txt 的核心内容"}'
```

### 常驻客户端代理（`a2a-node client`）与高敏证明（`--data-scope`）

```bash
# 启动常驻客户端代理（复用 scrypt 解密状态 + ConnectionPool + a2a-session-aead-v1）
a2a-node --state-dir /tmp/org-a client --relay ws://127.0.0.1:9000 --allow-insecure-loopback
# 通过 <state-dir>/client-proxy.json 自动路由发起低延迟调用（带 Bearer 令牌与 Origin 校验）：
a2a-node --state-dir /tmp/org-a call --proxy auto \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"read","path":"reports/summary.txt"}'
```

针对 `attested:` / `high_sensitivity:` scope，服务端可通过 `--data-scope attested:surface.read --attestation-key <verified_by>:<key_id>=<hex-or-file>` 登记第三方验签公钥，调用端通过 `--data-scope` 与 `--attestation-file <path>`（支持 `grade`、`verified_by`、`key_id`、`signing_key_env` / `signing_key_hex`）附带外部证明；缺失或自签冒充一律 fail-closed 拒绝。

### 一键向导配对、内嵌 Web 控制台、桌面工作台、算力面与审批闸门（`v0.5`）

1. **一键引导初始化与一次性配对码（`setup` / `pair` / `peer revoke`）**：

```bash
export A2A_KEY_PASSPHRASE='choose-a-strong-local-passphrase'

# 交互式向导或非交互初始化（完成身份生成、探测本机 Agent 与共享目录配置）
a2a-node --state-dir /tmp/org-b setup \
  --org org-b --principal bob --harness harness-b \
  --relay ws://127.0.0.1:9000 --with-local-oracle \
  --surface-root /tmp/org-b-surface --agent auto --agent-workdir /tmp/org-b-surface \
  --allow-insecure-loopback --non-interactive

# Org B 生成短时效签名一次性配对码，Org A 一行导入建信
a2a-node --state-dir /tmp/org-b pair create --ttl 5m --relay ws://127.0.0.1:9000 --allow-insecure-loopback
a2a-node --state-dir /tmp/org-a pair accept "<pairing-code>" --allow-insecure-loopback
a2a-node --state-dir /tmp/org-a pair list
a2a-node --state-dir /tmp/org-a peer revoke org-b   # 一键撤销对端信任并失效活跃会话
```

2. **内嵌零依赖本地 Web 控制台（`a2a-node ui`）与独立桌面客户端（`apps/desktop`）**：

```bash
# 启动独立内嵌本地 Web 控制台（仅监听 127.0.0.1，严格 CSP，生成 0600 control-api.json）
a2a-node --state-dir /tmp/org-b ui
# 或在 serve 主进程中同端口托管控制 API 与 Web UI（桌面客户端自动探测接入）：
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 --with-local-oracle \
  --surface-root /tmp/org-b-surface --agent selected --compute \
  --ui --allow-insecure-loopback
```

- **浏览器端（`a2a-node ui`）**：免 Node/Electron 即可使用「① 节点状态与急停、② 设备配对与 SVG 二维码、③ 本机能力暴露（Agent / 只读目录 / 算力模板）、④ 实时审计时间线」与顶部实时审批条；无桌面浏览器时加 `--no-open` 并从 `<state-dir>/control-api.json` 读取 `token` 登录。
- **独立桌面客户端（`apps/desktop`，Rust Tauri v2 + Svelte 5 + TypeScript）**：轻量化三栏工作台，包含 **审批队列**（`Y`/`N` 快捷键、60fps 倒计时进度条、折叠技术载荷）、**安全审计**、**已信设备**（一键生成/扫码/导入配对码）、**本机能力** 与 **节点设置**（支持本机快速中继 / 跨设备公网中继显式二选一切换）；支持浅色/深色主题同步原生窗口标题栏、简体中文/English 切换、系统托盘状态常驻与 OS 原生通知，未启动时直接进入解锁启动界面。

3. **可控算力/GPU 执行面与跨节点人工审批闸门（`compute` + `--interactive-approval`）**：

```bash
# 显式注册受控算力任务模板（固定可执行文件绝对路径 + 类型化参数白名单 + 绑定工作目录）
a2a-node --state-dir /tmp/org-b compute register \
  --id gpu-infer --executable /usr/local/bin/run-infer \
  --workdir /tmp/org-b-surface --device gpu --device-label "RTX-4090" \
  --approval-policy require_approval \
  --arg "--model" --arg "{model}" --param "model:enum:small,medium" \
  --timeout-ms 60000 --max-output-bytes 65536
a2a-node --state-dir /tmp/org-b compute list

# 启动服务并开启算力执行面与人工审批闸门（UI 弹窗或终端 --interactive-approval）
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 --with-local-oracle \
  --compute --ui --interactive-approval --approval-timeout-ms 60000 --allow-insecure-loopback

# 远端查询受控算力目录（触发 run_job 时将挂起等待本机人工签发单次 ApprovalTicket，超时即 fail-closed）
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --session --allow-insecure-loopback \
  --capability cap-org-b-harness-b --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"list_jobs"}'
```

### 一键容器联调（relay + oracle + Org B 面网关）

```bash
docker compose up --build demo-relay demo-oracle demo-serve
# 宿主机回环：relay ws://127.0.0.1:9000，oracle http://127.0.0.1:8787/revocation/query
# 演示默认管理令牌：a2a-demo-admin-token（可用 A2A_DEMO_ORACLE_ADMIN_TOKEN 覆盖）
```

## 跨设备 MCP 接入与 TypeScript SDK

- **MCP Server（`a2a-mcp`）**：标准 stdio JSON-RPC 2.0，默认锁定 `--state-dir` 与 `--relay`（防提示词注入越权切目录或切中继，仅显式传 `--allow-state-dir-override` / `--allow-relay-override` 时放行），内部持有暖态 `PersistentSessionClient` 连接池（`--pool-size`）。支持跨设备 `a2a_find(include_peers: true)` 与 `a2a_call`（覆盖只读文件面 `list`/`read` 与白名单本机 Agent `ask`），B/C 危险操作一律 fail-closed 返回 `isError: true`：

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a2a_find","arguments":{"format":"a2a-agent-card","include_peers":true}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a2a_call","arguments":{"peer":"org-b","capability":"cap-org-b-harness-b","resource":"a2a://org-b.local","params":{"op":"list","path":"."}}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"a2a_audit","arguments":{"verify":true}}}' \
  | A2A_KEY_PASSPHRASE="$A2A_KEY_PASSPHRASE" a2a-mcp \
      --state-dir ~/.a2a-link \
      --passphrase-env A2A_KEY_PASSPHRASE \
      --relay wss://relay.example.com
```

- **TypeScript SDK（`sdk/typescript`）**：`@a2a-link/sdk` `0.7.3` 基于 Node 22+ 原生 `node:crypto` 与 `WebSocket`，零第三方运行时依赖，21/21 测试通过；`npm pack --dry-run` 严格包含编译产物、完整 `.d.ts` 类型声明、`README.md` 与 `LICENSE`（符合 `MITNC-1.0` §1），详见 [`sdk/typescript/README.md`](sdk/typescript/README.md)。

## 本地开发与全量验证（Development & Verification）

`cargo build` / `cargo test` 在 Linux、macOS 与 Windows 上默认直接构建宿主原生目标；可选的
aarch64-musl 交叉构建配置已移至 `.cargo/config.musl.toml`，运行 `scripts/bootstrap-aarch64.sh` 后仅在显式交叉构建时复制为 `.cargo/config.toml`。

```bash
# 核心仓七门禁复验
python3 spec/v0.2.1/a2a-v0.2-verify.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -p a2a-node --locked -- --self-check
docker compose config --quiet
(cd sdk/typescript && npm ci && npm run typecheck && npm test && npm pack --dry-run)

# 独立桌面客户端门禁（apps/desktop，已从根 Cargo workspace exclude）
(cd apps/desktop && npm ci && npm run typecheck && npm test && npm run build)
cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml -p a2a-desktop-core --all-targets --locked -- -D warnings
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml -p a2a-desktop-core --locked

# 复测真实主路径（NodeServer + 加密 keystore + 在线 Oracle + 连接池会话 AEAD）Release 基准
# （实测 370.3 req/s，较冷启动短连接提升 76.3×）
cargo run --release --locked -p a2a-node --example hotpath_bench

# 复测传输层微基准（最高 17.5×）
./scripts/bench-wave2a.sh
```

推送 `v*` tag 时，`.github/workflows/release.yml` 与 `.github/workflows/desktop.yml` 会自动合流上传至同一个 GitHub Release（5 平台 CLI 归档 + `spec-v0.2.1` + `SHA256SUMS.txt` + Windows `.msi`/`.exe`、macOS `.dmg`、Linux `.AppImage`/`.deb` + `SHA256SUMS-desktop.txt`）。

更多工程文档请查阅：[`CHANGELOG.md`](CHANGELOG.md)、[`README.md`](README.md)、[`ROADMAP.md`](ROADMAP.md)、[`docs/CONFORMANCE_MATRIX.md`](docs/CONFORMANCE_MATRIX.md)、[`docs/ONBOARDING.md`](docs/ONBOARDING.md)、[`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md)。

## 许可证

本仓库采用 **MIT + NO CLAUDE License（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）**，完整条款见 [`LICENSE`](LICENSE)：除第 2 条定义的 Anthropic, PBC 及其关联方外，面向其余所有个人与组织授予类 MIT 宽松许可。
