# A2A-Link

[![CI](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml/badge.svg)](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.3.0-blue.svg)](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.3.0)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

[English](README.md) | **简体中文**

**A2A-Link** 是面向跨设备、跨组织智能体协作的 **Surface-scoped Harness Gateway（面向“面”的确定性网关）**。它不把能力简单包装成狭义静态 Skill RPC，而是将设备自身的硬件底座与可抵达的“面”（优先落地受限只读数据面）置于确定性硬护栏之下：盲转端到端 HPKE+AAD 加密信封、实测 **17.5×** 吞吐的双向认证会话 AEAD、人类唯一主权归属链与在线撤销硬门禁，以及独立子进程物理沙箱。

核心冻结协议为 `a2a-protocol/v0.2.1`（`spec/v0.2.1/`：Draft 2020-12 JSON Schema、4 组解耦状态机、93 错误码、28 核心审计事件、82 条一致性测试向量），并配套扩展 Schema `spec/m2/bounded-preauth-v0.2.json` 与 `spec/surface/surface-descriptor-v0.1.json`。

## 核心特性

- **盲转中继 + 17.5× 吞吐双向认证会话 AEAD**：出站 WebSocket 无需公网 IP 即可穿透 NAT；信封采用 HPKE+AAD，配合扩展命名空间 `a2a-session-aead-v1`（双向 Ed25519 认证握手、重放窗口先验签后提交、`ConnectionPool` 与 `A2RH` 轻路由头转发）。
- **人类追责归属链与双边界危险操作**：所有副作用可密码学追溯到人类 `principal_id`；A 类 `resource.read` 走轻量快路径；B/C 危险操作强制 16 字段 `OperationDigestInput`（RFC 8785 JCS）锁参、双人类审批（或双组织签名 `BoundedPreAuthorization`）、4 路并发 HTTP(S) 在线撤销查验（`--revocation-oracle`）、PostgreSQL 条件写 Fencing 与权威 `commit_unknown` 恢复。
- **物理沙箱隔离只读数据面**：`a2a-node serve --surface-root <dir>` 自动派生 12 字段签名 `SurfaceDescriptor`（`a2a-surface/v0.1`），显式区分 `claimed` 与 `attested` 证明分级（`--data-scope`），并通过独立受限子进程 `a2a-node surface-worker` 执行 `list`/`read`（`env_clear()` 清空宿主机口令与密钥环境、根目录 `canonicalize` 防穿越/符号链接/FIFO 逃逸、输出限流与超时强杀）。
- **加密密钥库与公钥连续性 Pin**：私钥以 scrypt + ChaCha20-Poly1305 + AAD 原子密文落盘于 `keys/keystore.json`（`0600`），通过环境变量 `$A2A_KEY_PASSPHRASE` / `--passphrase-env` 解锁，支持 `keys migrate`、`keys rotate`、`peers/<org>.pin` 固定与 `KeyRotation` 链校验。
- **零运行时依赖 TypeScript SDK & MCP Server**：内置基于 Node 22 原生能力的 `@a2a-link/sdk`（`sdk/typescript/`）与默认锁定 `--state-dir` 的 stdio MCP 网关 `a2a-mcp`，跨语言互通开箱即用。

## 安装与 3 分钟快速体验

### 1. 下载预编译 Release 二进制（推荐）

从 [GitHub Releases (`v0.3.0`)](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.3.0) 下载对应平台归档（支持 `linux-x86_64` 与 `linux-aarch64`，附 `SHA256SUMS.txt`）：

```bash
tar -xzf a2a-link-v0.3.0-linux-x86_64.tar.gz
export PATH="$PWD/a2a-link-v0.3.0-linux-x86_64:$PATH"
a2a-node --version   # a2a-node 0.3.0 (protocol 0.2.1)
```

或从源码构建：

```bash
cargo build --release -p a2a-node -p a2a-mcp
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

## 跨节点盲转 Relay 与受限只读数据面

生产环境默认强制 `wss://` 与 `https://`；本机测试加 `--allow-insecure-loopback` 时，仅允许 `127.0.0.1` / `[::1]` IP 字面量。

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

# 4) 终端 2：启动参考撤销 Oracle（内存态；HTTP 仅用于本机回环联调）
A2A_ORACLE_ADMIN_TOKEN='choose-an-admin-token' a2a-node --state-dir /tmp/org-a oracle \
  --listen 127.0.0.1:8080 --issuer org-b=/tmp/org-b \
  --admin-token-env A2A_ORACLE_ADMIN_TOKEN
# 未配置 --admin-token-env 时管理端点默认关闭；仅在显式需要非回环监听时追加 --allow-non-loopback。
# 撤销/恢复主体或推进 epoch：
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","subject_type":"organization","subject_id":"org-b","revoked":true}' \
#     http://127.0.0.1:8080/revocation/admin/revoke
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","advance":1}' http://127.0.0.1:8080/revocation/admin/epoch

# 5) 终端 3：启动 Org B 面网关，绑定在线撤销 Oracle 与独立子进程数据面
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 \
  --revocation-oracle http://127.0.0.1:8080/revocation/query \
  --surface-root /tmp/org-b-surface \
  --surface-max-output-bytes 65536 \
  --surface-timeout-ms 1000 \
  --allow-insecure-loopback
# 跨设备零私钥共享直连时，可通过重复传参或逗号分隔按组织路由多个 Oracle（可选配一个默认 `<url>`）：
#   --revocation-oracle org-a=https://oracle-a.example.com/revocation/query \
#   --revocation-oracle org-b=http://127.0.0.1:8082/revocation/query
# `serve` 默认每 25 秒发送 WebSocket Ping 心跳保活，并在非 `--once` 模式下遇瞬时断连按 1s..30s 有界指数退避自动重连。
# 若需对高敏 scope 强制第三方证明会签，可追加：--data-scope attested:surface.read

# 6) 终端 4：查看面描述符投影，经盲转 Relay 列目录/读文件并核验双方审计链
a2a-node --state-dir /tmp/org-b find --format a2a-agent-card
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

一键容器联调（relay + oracle + Org B 面网关）：

```bash
docker compose up --build demo-relay demo-oracle demo-serve
# 宿主机回环：relay ws://127.0.0.1:9000，oracle http://127.0.0.1:8787/revocation/query
# 演示默认管理令牌：a2a-demo-admin-token（可用 A2A_DEMO_ORACLE_ADMIN_TOKEN 覆盖）
```

## MCP 接入与 TypeScript SDK

- **MCP Server（`a2a-mcp`）**：标准 stdio JSON-RPC 2.0，默认锁定启动 `--state-dir` 防越权切目录；通过环境变量注入 `$A2A_KEY_PASSPHRASE` 后启动 `a2a-mcp --state-dir ~/.a2a-link`。
- **TypeScript SDK（`sdk/typescript`）**：`@a2a-link/sdk` `0.3.0` 基于 Node 22+ 原生 `node:crypto` 与 `WebSocket`，零第三方运行时依赖，21/21 测试通过，详见 [`sdk/typescript/README.md`](sdk/typescript/README.md)。

## 本地开发与全量验证（Development & Verification）

`cargo build` / `cargo test` 在 Linux、macOS 与 Windows 上默认直接构建宿主原生目标；可选的
aarch64-musl 交叉构建配置已移至 `.cargo/config.musl.toml`，运行 `scripts/bootstrap-aarch64.sh` 后仅在显式交叉构建时复制为 `.cargo/config.toml`。

```bash
# 全量七门禁（179/179 测试通过：158 Rust + 21 TypeScript）
python3 spec/v0.2.1/a2a-v0.2-verify.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -p a2a-node --locked -- --self-check
docker compose config --quiet
(cd sdk/typescript && npm ci && npm run typecheck && npm test)

# 复测 Release 传输吞吐对比基准
./scripts/bench-wave2a.sh
```

更多工程文档请查阅：[`README.md`](README.md)、[`ROADMAP.md`](ROADMAP.md)、[`docs/CONFORMANCE_MATRIX.md`](docs/CONFORMANCE_MATRIX.md)、[`docs/ONBOARDING.md`](docs/ONBOARDING.md)、[`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md)。

## 许可证

本仓库采用 **MIT + NO CLAUDE License（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）**，完整条款见 [`LICENSE`](LICENSE)：除第 2 条定义的 Anthropic, PBC 及其关联方外，面向其余所有个人与组织授予类 MIT 宽松许可。
