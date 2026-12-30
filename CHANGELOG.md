# Changelog

All notable changes to **A2A-Link** are documented in this file.
The frozen protocol core `spec/v0.2.1/` remains strictly untouched across releases.

## [0.7.3] - 2026-12-30

### Added
- **Built-in CLI AI Assistant One-Click Tool Execution Permission Toggle (`crates/a2a-runtime/src/surfaces/agents.rs`, `storage/l0_net.rs`, `crates/a2a-node/src/control.rs`, `main.rs`, `apps/desktop`)**:
  - Added backward-compatible `agent_execution_modes: BTreeMap<String, AgentExecutionMode>` (`safe` default ↔ `auto_tools`) to `AgentSurfaceConfig` (`agent-surface.json`) and `execution_mode` to `AgentProbeResult`.
  - Mapped headless `auto_tools` flags for all 5 built-in CLI adapters: `agy` (`--dangerously-skip-permissions -p`), `opencode` (`run --auto`), `claude` (`--dangerously-skip-permissions -p`), `codex` (`exec --skip-git-repo-check --full-auto`), and `gemini` (`--yolo -p`).
  - **Fail-closed Three-Circle Guard**: `auto_tools` is strictly permitted ONLY when the verified caller circle is `TrustCircle::SelfDevice` AND the built-in adapter is explicitly configured as `auto_tools`; `friend`, `guest`, and missing/unknown callers are forced back to `safe` with zero auto-approval flags, and the effective `execution_mode` is recorded in `agents.ask` response metadata.
  - Added `a2a-node agents mode [<id> [safe|auto_tools]] [--json]` CLI subcommand and `MODE` column in `a2a-node agents discover`.
  - Extended Control API with `PUT /api/v1/agents` (alongside backward-compatible `POST /api/v1/agents/select`) supporting optional `agent_execution_modes`, atomic persistence, live `AgentSurfaceRuntime` hot reload without node restart, and `control.agents_updated` audit events; bridged through `a2a-desktop-core` / `src-tauri` without adding Tauri permissions (`core:default`).
  - Added a compact dual-state `纯对话` / `允许执行` (`Chat only` / `Allow tools`) toggle with `self_device`-only Tooltip to `AccessWorkspace.svelte` for installed/enabled built-in CLI assistants, maintaining zero horizontal overflow and 100% ZH/EN `i18n.ts` parity with 0 dead keys.

## [0.7.2] - 2026-12-30

### Fixed
- **Public `wss://` peer online green-dot timeout & flicker (`crates/a2a-node/src/control.rs`, `apps/desktop/src/App.svelte`)**:
  - Raised `PEER_PRESENCE_QUERY_TIMEOUT` from `1200ms` to `5000ms` so public TLS + WebSocket + 2-round challenge-response presence checks complete reliably on real WAN networks.
  - Upgraded `PeerPresenceCache` to single-flight non-blocking stale-while-revalidate (`8s` fresh TTL, `60s` stale grace TTL, `8s` retry throttle, `2.5s` cold-start wait) so `GET /api/v1/peers` never blocks the desktop UI and transient relay jitter never flashes online peers grey.
  - Added gentle 15-second foreground peer-presence polling in `App.svelte` while connected so online/offline indicators update automatically.
- **Partial-platform Desktop Release publishing (`.github/workflows/desktop.yml`)**: Relaxed `publish-release` (`Attach Desktop Installers to GitHub Release`) so Windows and Linux installers still attach to the GitHub Release whenever `frontend-and-core` succeeds and at least one platform build succeeds, rather than being skipped if another runner (e.g. macOS) cancels or fails.

## [0.7.1] - 2026-12-30

### Fixed
- **Cross-device pairing loopback oracle injection (`crates/a2a-node/src/control.rs`)**: `handle_pairing_create` and `handle_pairing_start_async` now only include `endpoints.oracle_url` when an external non-loopback `https://` oracle is configured, or when `allow_insecure_loopback == true` on a loopback relay — preventing desktop cross-device `wss://` pairing creation from failing due to `--with-local-oracle`.
- **Long-lived `ConnectionPool` dead-socket hangs (`crates/a2a-transport/src/client.rs`, `transport.rs`)**: Added per-socket `last_active` timestamps and idle eviction TTL (`45s`), bounded connect (`15s`) / handshake (`20s`) / I/O (`150s`) timeouts, and single fresh-socket retry when a recycled pooled socket hits an I/O error, EOF, or timeout.
- **24-hour `InstanceLease` expiration across multi-day connections (`crates/a2a-runtime/src/storage/l0_net.rs`)**: Callers dynamically sign fresh 24-hour `InstanceLease` records on remote calls without modifying `spec/v0.2.1/`; providers verify against pinned peer keys, atomically refresh memory & disk caches, fail closed on forged/expired leases, and preserve legacy fallback.
- **CLI assistant empty `stdout` diagnostics (`crates/a2a-runtime/src/surfaces/agents.rs`)**: When a local CLI agent exits `0` with empty `stdout` and non-empty `stderr`, returns sanitized diagnostics in `answer` and `stderr_notice` (`empty_stdout: true`).

### Added
- **Blind-Relay 6-Digit One-Step Pairing & Particle Globe PNG Cards (`crates/a2a-transport/src/relay.rs`, `crates/a2a-runtime/src/storage/pairing.rs`, `crates/a2a-node/src/control.rs`, `apps/desktop`)**:
  - In-memory ephemeral pairing mailbox on the blind relay (`TTL <= 15m`, global/per-IP capacity caps, dedicated read-only `pair_poll` rate bucket vs mutating/lookup rate bucket, zero disk persistence) with `scrypt` + `ChaCha20-Poly1305` E2EE and mutual 4-group SAS verification.
  - Zero-dependency Canvas 2D Fibonacci-sphere `ParticleGlobe.svelte` (respecting `prefers-reduced-motion: reduce`), pure TypeScript PNG `tEXt` chunk (`a2a-link-pair`) encoder/decoder (`pairingCard.ts`), one-click save/copy PNG trust card, drag/drop & `Ctrl+V` paste recognition, gentle 3.5s polling with exponential backoff, and smooth offline / legacy text fallback.
- **`a2a-mcp` High-Level Peer Tools, Dynamic Relay Profile Following & Codex TOML Config (`crates/a2a-mcp`, `a2a-desktop-core`, `apps/desktop`)**:
  - Added `a2a_ask_peer`, `a2a_list_files`, and `a2a_read_file` strictly reusing L0 A-class `resource.read` guardrails, improved `a2a_call` schema and actionable error diagnostics, and added `mtime`-aware `node-profile.json` dynamic relay following (`--follow-profile` or omitted `--relay`).
  - Desktop settings now generate both JSON (Claude / Cursor) and Codex TOML (`~/.codex/config.toml`) snippets with a quick toggle and dynamic relay following by default.
- **Authenticated Relay Peer Presence (`crates/a2a-transport/src/relay.rs`, `client.rs`, `crates/a2a-node/src/control.rs`)**: Ed25519-authenticated `presence_auth`/`presence_query` returning live boolean online status strictly for explicitly queried trusted `org_id`s (never enumerating all nodes), cached for 8s in `GET /api/v1/peers`.

### Changed
- **Desktop GUI Polish (`apps/desktop`)**: Replaced top-right 8-ray settings gear icon with minimalist 3-dot `more` icon (`TopNav.svelte` / `Icon.svelte`), shortened probe button to `探测节点` / `Detect node`, and hardened narrow-drawer header wrapping.

## [0.7.0] - 2026-12-29

### Added
- **Three-Circle Trust Model, Fail-Closed Per-Peer ACL & Stranger Doorbell (`crates/a2a-runtime/src/storage/trust.rs`, `doorbell.rs`, `pairing.rs`, `spec/surface/trust-circle-v0.1.json`)**:
  - Introduced explicit `self_device`, `friend`, and `guest` trust circles with fail-closed `PeerPolicy` (`allowed_surface_kinds`, `allowed_surface_ids`, `approval_mode`, call/byte budgets, and TTL expiry), preserving automatic `self_device` compatibility for legacy paired peers.
  - Added signed Scoped Pairing Invites (`create_scoped_pairing_offer`) with atomic zero-grace-window policy persistence prior to peer bundle import, plus automatic `guest` peer reclamation upon single-use exhaustion or expiry and ACL-filtered `surfaces.discover` projection.
  - Added Stranger Public Agent Cards (`export_public_agent_card`, zero private directory/agent leakage) and signed `A2KN` Doorbell (`Knock`) routing over the blind relay with anti-abuse guardrails (`doorbell_enabled = false` default fail-closed, persistent `blocked_peers` silent drop, per-fingerprint cooldown, bounded 64-item queue) and 4-way owner disposition (`reject`, `block`, `allow_guest_once`, `promote_friend`).
- **Unified `SurfaceDescriptor v0.2` & Universal Controlled Agent Surface with 4 Deterministic Guardrails (`crates/a2a-protocol/src/surface.rs`, `crates/a2a-runtime/src/surfaces/egress_proxy.rs`, `guardrails.rs`, `spec/surface/surface-descriptor-v0.2.json`)**:
  - Standardized 5 surface kinds (`data`, `controlled_agent`, `transfer`, `storage_drop`, `compute`) under `SurfaceDescriptorV2` while preserving full v0.1 backward compatibility.
  - Built a zero-dependency **Local Controlled Egress Policy Proxy** (`127.0.0.1:0`, per-execution constant-time `Proxy-Authorization`, HTTP + `CONNECT`, strict domain allowlist, bare IP / numeric-shorthand rejection, DNS-first dual IP validation eliminating TOCTOU DNS Rebinding across RFC 1918/loopback/CGNAT/link-local/cloud-metadata/ULA/IPv4-mapped IPv6/NAT64, local Control API port blocking, and `egress.blocked` audit emission).
  - Enforced isolated browser profile directory validation (hard-rejecting Chrome/Edge/Chromium/Brave/Firefox/Safari default profile dirs across Linux/macOS/Windows, `/`, `$HOME`, and `state_dir`), human approval gating for `friend`/`guest`, and deterministic output credential redaction (`Cookie`, `Set-Cookie`, `Authorization: Bearer ...`, JWTs, API keys) with `redaction_count`.
- **Star-Control Async Job Engine, Local Isolated Storage Drop & Streaming AEAD Sealed Push (`crates/a2a-runtime/src/surfaces/async_jobs.rs`, `storage_drop.rs`, `transfer.rs`, `spec/surface/sealed-drop-v0.1.json`, `crates/a2a-mcp`)**:
  - Added `AsyncJobManager` (`queued -> waiting_approval -> running -> verifying -> completed | failed | cancelled | expired`) with signed acceptance receipts, SSE progress notifications, and bilateral task-abort cancellation.
  - Added extensible `DropStorageBackend` trait + built-in `LocalDropStorage` (`drop.create` / `drop.stat` / `drop.claim` / `drop.delete`) with isolated canonicalized directory confinement, byte quotas, background TTL auto-purge, atomic single-use `upload_token` burn before body read, strict `owner_org_id` binding, and zero-knowledge ciphertext storage.
  - Added extensible `TransferEngine` trait + zero-extra-dependency `NativeHttpTransferEngine` supporting both `direct_return` and `sealed_drop` (chunked `A2SD` v1 ChaCha20-Poly1305 AEAD bound to `claim_id || chunk_index || is_final` AAD, direct blind upload to Node C, immediate `K_data` zeroization, and dual `sha256_plain` / `sha256_cipher` verification).
  - Expanded `a2a-mcp` with `circle`/`surface_kind` filtering on `a2a_find` and star multi-hop tools (`a2a_operate`, `a2a_drop_create`, `a2a_drop_claim`, `a2a_transfer_run`, `a2a_job_status`, `a2a_job_cancel`), keeping ephemeral `K_data` strictly in memory.
- **Control API, CLI, Tauri Core & Desktop UI (`crates/a2a-node`, `apps/desktop`)**:
  - Extended Control API (`/api/v1/peers/policy`, `/api/v1/knocks`, `/api/v1/knocks/decide`, `/api/v1/doorbell`, `/api/v1/controlled-agents`, `/api/v1/transfer`, `/api/v1/storage-drop`, `/api/v1/jobs`, `/api/v1/jobs/cancel`, plus SSE `knock` & `job` events), `a2a-node` CLI subcommands, and `a2a-desktop-core` / `src-tauri` bindings.
  - Upgraded Desktop UI (`apps/desktop`) with 3-circle filtering & visual semantics, Scoped Friend Invite wizard, live Per-Peer ACL editor, Doorbell 4-way card (`knock-doorbell`), Cross-Node Async Transfers card (`async-transfers`), Controlled Agent / Transfer / Storage Drop config panels, plain-language bilingual v0.7.0 audit copy + `trace_id` correlation filter (100% ZH/EN parity, 0 dead keys), and 19/19 Vitest coverage.
- **Security Red-Team & Real 4-Node Star Multi-Hop E2E Tests**: Added `crates/a2a-runtime/tests/v070_security_and_e2e.rs` and `crates/a2a-mcp/tests/v070_four_node_e2e.rs` (real 4-node star `Initiator -> Node A -> Node C -> Node B -> Initiator` E2E over live `BlindRelay`).

### Changed
- **Version Alignment (`0.7.0`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.7.0` while keeping `spec/v0.2.1/` strictly untouched.

## [0.6.2] - 2026-12-29

### Fixed
- **Prevent Switch Overflow in Long-Label Agent Tiles (`apps/desktop`)**:
  - Updated `Tooltip.svelte` `.tooltip-anchor` to default to `flex: none;` (non-shrinking) with an opt-in `shrink` prop (`flex: 0 1 auto; min-width: 0;`) applied specifically to `TopNav.svelte`'s `.node-identity`, preventing wrapped switches, buttons, and pills from being compressed past their fixed widths in flex rows.
  - Hardened `OverviewWorkspace.svelte` `.agent-tile` (`min-width: 0; overflow: hidden;`), converted `.agent-tile-top` to a rigid two-column grid (`grid-template-columns: minmax(0, 1fr) auto`), constrained `.agent-tile-title-row` and `.meta-mono` truncation (with full-name `title` tooltip), and added `flex: 1; min-width: 0;` to `.agent-info` in `AccessWorkspace.svelte`.
- **Clean Agent Version Formatting (`apps/desktop/src/lib/humanize.ts`)**:
  - Added `formatAgentVersion(version)` so numeric versions receive a `v` prefix (`2.1.302 (Claude Code)` → `v2.1.302 (Claude Code)`) while already-prefixed or tool-named strings (`opencode v2.6.7`, `v1.2.3`) are rendered without duplicate `v` prefixes across `OverviewWorkspace.svelte` and `AccessWorkspace.svelte`.

### Changed
- **Version Alignment (`0.6.2`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.6.2` while keeping `spec/v0.2.1/` and `crates/` untouched.

## [0.6.1] - 2026-12-29

### Changed
- **Desktop Craft Polish, Zero-Jitter Scrollbars & Optical Alignment (`apps/desktop`)**:
  - Enabled `scrollbar-gutter: stable;` across all scrollable views (`OverviewWorkspace.svelte`, `AccessWorkspace.svelte`, `AuditWorkspace.svelte`, `DetailSheet.svelte`, `OnboardingView.svelte`, `CommandPalette.svelte`, and the Overview Fleet Matrix) with calibrated symmetric `.sheet-body` padding (`20px` left, `14px` right + `6px` stable scrollbar gutter) and quiet `6px` resting scrollbar styling to eliminate horizontal layout jitter on Windows WebView2.
  - Removed the redundant "Show raw MCP JSON" toggle and collapsible raw JSON block from `SettingsSheet.svelte`, leaving a crisp full-width one-click "Copy MCP config" primary button, deleted the obsolete `settingsMcpShowConfig` / `settingsMcpHideConfig` i18n keys (`100%` ZH/EN parity, zero dead keys), and audited optical vertical alignment across all toggles, chevrons, and horizontal action rows.
- **Scalable Multi-Device Spatial Bézier Topology Stage (`OverviewWorkspace.svelte`)**:
  - Upgraded the Overview topology card with a live summary eyebrow (`N trusted devices · M capabilities enabled`) and direct `+ Pair device` quick action (shared `PairingModal.svelte` available directly from Overview without navigating to Access).
  - Implemented 3 adaptive density tiers: 0 devices (dashed architectural pairing placeholder), 1–4 devices (independent interactive peer nodes with Cubic Bézier SVG fan paths into the central Relay Hub, hover path illumination + sibling dimming to `0.3`, and click-to-open unified `DetailSheet` via `PeerDetailContent.svelte`), and 5–50+ devices (4-track locked stage showing top 3 online-prioritized peers + a multi-strand converging Cluster Node expanding an inline searchable & filterable `Fleet Matrix`).
- **Modular Spatial Card Deck (`apps/desktop/src/lib/cards.ts`, `OverviewCard.svelte`, `OverviewWorkspace.svelte`)**:
  - Replaced the fixed lower overview lists with a `920px` 12-column dense modular card container (`grid-auto-flow: dense`, `span 6` compact / `span 12` wide) with a unified `OverviewCard.svelte` shell, inline "Customize cards" edit mode (1-click card visibility library, half/full width toggle, HTML5 Drag & Drop + accessible arrow reorder, layout reset), and whitelist-validated `localStorage` persistence.
  - Shipped 5 distinct real-data cards: **Local AI agents** (`agents-deck`, tactile tiles + Fluid Switch hot-reload), **Live security pulse** (`activity-pulse`, 3px CSS outcome ratio micro-bar + vertical 1px hairline timeline with SSE arrival highlight), **Shared boundaries & compute** (`boundary-bay`, dual-bay read-only folder chip dock + clickable compute template capsules opening `ComputeDetailContent` `DetailSheet`), **Trusted devices** (`peers-dock`, compact peer badges synchronized on hover with the top Bézier topology paths), and **Audit chain & node telemetry** (`node-telemetry`, registered in the card library for 1-click addition with large `tabular-nums` verified count, re-verify action, relay summary, and pause/resume control).
- **Restrained Physical Pointer-Responsive Micro-Interactions (`apps/desktop/src/lib/pointer.ts`)**:
  - Added zero-dependency `requestAnimationFrame`-throttled `pointerSurface` (subtle Paper & Ink specular sheen + hairline border highlight on main cards and a `16px` drafting dot-grid loupe inside the topology stage) and `magneticPull` (`±2.5px` micro-magnetic pull with spring return on topology nodes and Relay Hub), automatically silenced under `@media (prefers-reduced-motion: reduce)`.
  - Added hover-follow ghost pill in `TopNav.svelte` and `translateX(2px)` directional arrow nudge on clickable rows across Overview, Access, and Audit.
- **Version Alignment (`0.6.1`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.6.1` while keeping `spec/v0.2.1/` strictly untouched.

### Fixed
- **Layered Overlay `Escape` Consumption (`apps/desktop/src/lib/escape.ts`)**: Added priority-ordered Escape dispatcher (`CommandPalette` 65 > `PairingModal` 60 > `DetailSheet` 55) so pressing `Escape` closes only the topmost overlay without dismissing underlying drawers.
- **Numeric Quota Draft Dirty Comparison (`AccessWorkspace.svelte`)**: Fixed `quotaDirty` comparing `<input type="number">` numeric values against strings by normalizing with `String(val ?? "")`.

## [0.6.0] - 2026-12-29

### Changed
- **Desktop Spatial Architecture Redesign (`apps/desktop`)**:
  - Replaced the legacy 5-page sidebar + rigid right inspector layout (`Sidebar.svelte`, `Topbar.svelte`, `ApprovalsWorkspace.svelte`, `DevicesWorkspace.svelte`, `CapabilitiesWorkspace.svelte`, `SettingsWorkspace.svelte`, and `.workspace-split`) with an open, spacious desktop security instrument centered around a single-row `54px` balanced floating top bar (`TopNav.svelte`) with a 3-segment spring-sliding pill switcher (**Overview** / **Access** / **Audit**, keyboard shortcuts `1`/`2`/`3`), node identity + relay tooltip, `⌘K` command trigger, 360° inertial refresh, Settings drawer button, and compact Pause/Resume control.
  - Introduced a unified portal-mounted frosted-glass slide-over sheet (`DetailSheet.svelte`, `20px` blur + `140%` saturation, `16px` radius, `240ms --ease-out-quart`, Esc/backdrop dismiss) reused across audit inspection (`AuditDetailContent.svelte`), trusted device & compute template inspection, and the layered Settings drawer (`SettingsSheet.svelte`, with instant Light/Dark and Chinese/English switching at the top and raw MCP JSON / manual control-plane forms folded by default).
  - Rebuilt **Overview** (`OverviewWorkspace.svelte`) with a light paper-ink architectural end-to-end SVG topology strip (trusted peers ── encrypted relay with subtle flow pulse & SSE event sweep ── local node, plus inline paused state & resume action), in-place high-priority approval focus morph card (multi-approval switcher, `2px` countdown rail, `Y`/`N` shortcuts, collapsible technical payload), and a minimal 2-column workbench combining recent plain-language audit activity (click to slide out detail sheet) with live-reloading local AI agent quick switches and shared folder chips.
  - Unified **Access** (`AccessWorkspace.svelte`) into a single spacious flow combining trusted devices & frosted QR pairing modal with local capability boundaries (local AI agents with inline workdir/default-agent draft bar, multi-root read-only folders with alias tooltips and collapsible quota/timeout settings, and clickable compute templates).
  - Expanded **Audit** (`AuditWorkspace.svelte`) to a full-width `960px` canvas with a single-row tamper-evident chain badge + search + spring-sliding category filter bar, SSE arrival hairline highlight, and slide-over detail sheet.
  - Added direction-aware view transitions (`180ms` ±`10px` horizontal shift with `backwards` fill-mode), upgraded Fluid Switch (`13px -> 17px` thumb stretch), harmonized `OnboardingView.svelte` and `CommandPalette.svelte` to `v0.6.0` `16px` geometry, and cleaned all obsolete i18n keys (`100%` ZH/EN parity, zero dead keys).
- **Version Alignment (`0.6.0`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.6.0` while keeping `spec/v0.2.1/` strictly untouched.

## [0.5.5] - 2026-12-29

### Changed
- **Desktop Typography Scale, OKLCH Surface Ladder & Layout Simplification (`apps/desktop`)**:
  - Standardized semantic typography tokens (`--text-title: 18px`, `--text-body: 13px`, `--text-sub: 12px`, `--text-meta: 11.5px`, `--weight-medium: 510`, `--weight-title: 590`) and `4px / 8px` spatial rhythm in `tokens.css` across all views and components.
  - Removed duplicate workspace `<h1>` headers (moving semantic `<h1>` into the `Topbar.svelte` breadcrumb) and consolidated duplicate status readouts (`Topbar.svelte` status dot on the left; clean right bar with `⌘K`, refresh, and pause/resume).
  - Calibrated 5-step paper-ink light (`#fafaf8` -> `#f3f3f0` -> `#ffffff` -> `#f5f5f2` -> `#ecece8`) and quiet graphite dark (`#101114` -> `#14161a` -> `#181a20` -> `#1e2128` -> `#242832` with `1px` `--inset-specular` top highlight) surface ladders.
  - Purified `ApprovalsWorkspace.svelte` empty state into a single-layer centered escort view with a subtle breathing status dot and pure-typography live telemetry links (trusted devices, enabled capabilities, verified audit entries), and layered `SettingsWorkspace.svelte` by collapsing raw MCP JSON and advanced manual control-plane connection forms by default.
- **Critical-Damping Non-Linear Motion & Unified Tooltip Warmup System (`apps/desktop`)**:
  - Added `--ease-out-quart`, `--ease-out-quint`, and `--ease-spring-snappy` curves with strict `140ms–260ms` timing and `prefers-reduced-motion: reduce` support.
  - Implemented view transition (`App.svelte`), smooth sliding indicators (`Sidebar.svelte`, `AuditWorkspace.svelte`, `DevicesWorkspace.svelte` pairing tabs), unified `grid-template-rows: 0fr -> 1fr` `Collapsible.svelte` accordions across all 5 workspaces, tactile switch thumb stretch and button `:active` scale, 360° refresh spin, blurred modal/command-palette entrance, SSE audit row hairline highlight (`isNew`), and hover-pausing countdown Toast.
  - Added zero-dependency `Tooltip.svelte` and `tooltip.ts` warmup group (`320ms` initial hover delay, `0ms` instant switching while open and within `250ms` grace period, keyboard `:focus-visible`, `Esc` dismiss, viewport clamping) replacing every native `title="..."` attribute across the desktop app.
- **Version Alignment (`0.5.5`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.5.5` while keeping `spec/v0.2.1/` strictly untouched.

## [0.5.4] - 2026-12-29

### Fixed
- **Windows npm `.cmd` Shim Compatibility (`opencode` & Native `.exe` Wrappers)**: Extended `resolve_windows_cmd_shim` in `crates/a2a-runtime/src/surfaces/agents.rs` (zero `cmd.exe`, zero path traversal) to support extensionless Node entrypoints under `node_modules` with a verified Node shebang (`#!/usr/bin/env node`, launched directly via `node.exe`) as well as safe relative `.exe` wrappers inside the shim directory (checked with `canonicalize` and `is_disallowed_shell_wrapper_path`). Added clear plain-language `Unavailable` status feedback and disabled-toggle protection in `CapabilitiesWorkspace.svelte`, plus positive/negative unit tests.
- **Multi-Root Read-Only Shared Folders (`surface_roots`)**: Extended `SurfaceConfig` and `SurfaceRuntime` in `crates/a2a-runtime/src/surfaces/files.rs`, `update_file_surface` in `l0_net.rs`, `PUT /api/v1/surfaces` in `control.rs`, and `a2a-node serve` in `main.rs` so all configured `surface_roots` are mounted concurrently. Single-root configurations retain exact backward compatibility; multi-root configurations list unique safe folder aliases under `"."` and route subpath `list`/`read` calls into per-root isolated `a2a-surface-worker` sandboxes with cross-root traversal and symlink escape protection, covered by unit and E2E tests.

### Changed
- **Desktop UX Simplification & Plain-Language Audit Localization (`apps/desktop`)**:
  - Removed the redundant lower "Recent activity" table from `ApprovalsWorkspace.svelte`; when no approvals are pending, shows a calm single-layer protection status state with an "Open audit log" link without forcing open an empty right inspector.
  - Lowered the 2-column responsive collapse breakpoint in `tokens.css` from `960px` to `820px` and refined the inspector width to `336px` so the minimum `960px` window stays cleanly side-by-side without unintended vertical stacking.
  - Redesigned `AuditWorkspace.svelte` and `DevicesWorkspace.svelte` inspectors to highlight plain-language titles, one-sentence explanations, and key facts while collapsing raw envelopes, digests, `task_id`/`trace_id`, and key fingerprints behind a developer toggle by default.
  - Completed bilingual plain-language localization in `apps/desktop/src/lib/humanize.ts` for all real backend audit events (`node.setup`, `cap.grant_issued`, `policy.decision_recorded`, `task.completed`, `peer.*`, `control.*`, `approval.*`) and protocol error codes (`IdRevocationStateStale`, `PolicyDenied`, `EnvDeadlineExceeded`, `EnvPayloadTooLarge`, `EnvExpired`, `EnvInvalidSignature`, `CapNotYetValid`, etc.), removed stale demo node mappings, and eliminated raw `event_name` leaks in fallbacks.
  - Removed harsh `:focus-visible` black outlines on text inputs in `tokens.css`, `CommandPalette.svelte`, and `AuditWorkspace.svelte`, replacing them with subtle border darkening and a low-opacity focus ring across light and dark themes.
- **Version Alignment (`0.5.4`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.5.4` while keeping `spec/v0.2.1/` strictly untouched.

## [0.5.3] - 2026-12-28

### Added
- **In-Band Challenge-Response Revocation Proof (`--with-local-oracle` Cross-Org Relay Fix)**: Resolved `IdRevocationStateStale` when two NAT-ed nodes pair over a blind `wss://` relay without external HTTPS revocation oracles:
  - Added optional `caller_revocation_proof` on `RemoteRequestPayload` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) and `revocation_challenge` responses on both `SessionCallResponse` (`a2a-session-aead-v1`) and single-packet HPKE envelopes, preserving 100% wire compatibility with existing `v0.5.2` blind relays.
  - Added bounded (`512` global / `128` per-peer, `30s` TTL) `PendingRevocationChallengeTable` in `NodeServer` bound to `(caller_org_id, subject_principal_id)` with atomic single-use consumption, `<= 60s` proof TTL enforcement, and full `authorize_concurrent` + `spec/v0.2.1` `verify_revocation_proof` verification while keeping `resource_org` `Organization` and `Capability` checks strictly on the local `ReferenceOracle`.
  - Preserved strict precedence and fail-closed boundaries: explicit external `--revocation-oracle` routes (per-org or default) always take exclusive priority and cannot be bypassed by in-band proofs; omitting `--with-local-oracle` continues to fail closed with `IdRevocationStateStale`.
  - Wired automatic 1-RTT challenge-response handling (max 1 retry, verifying `issuer_org_id == self.org_id` and `subject_id == self.principal_id`) across `NodeClient`, `PersistentSessionClient`, `a2a-node call`, `a2a-node client`, and `a2a-mcp`.
  - Linked `NodeServer::invalidate_peer` (`peer revoke`) and `NodeServer::set_kill_switch(true)` to immediately purge all `pending_revocation_challenges`.
  - Added unit tests (`l0_net`), positive & red-team E2E tests (`crates/a2a-node/tests/relay_e2e.rs`), and `a2a-mcp` E2E coverage (`crates/a2a-mcp/tests/mcp_stdio.rs`).

### Fixed
- **Desktop P2 Cleanup (`apps/desktop`)**:
  - Removed 12 unused legacy translation keys from `apps/desktop/src/lib/i18n.ts` and verified complete ZH/EN key alignment.
  - Added `min-width: 0;` to `.search-trigger` under `@media (max-width: 1020px)` in `apps/desktop/src/components/Topbar.svelte` so the search trigger shrinks cleanly on narrow windows.
  - Persisted `relay_mode` in `node-profile.json` / `BootstrapStatus` (`configured_relay_mode`) and updated `inferRelayMode` in `apps/desktop/src/lib/humanize.ts` so a Local Quickstart node that fell back from `:9000` to an ephemeral loopback port stays recognized as `local_quickstart` after stopping, without misclassifying explicit `cross_device` loopback debug configurations.
- **Version Alignment (`0.5.3`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.5.3` while keeping `spec/v0.2.1/` strictly untouched.

## [0.5.2] - 2026-12-28

### Added
- **Explicit Two-Option Relay Mode Switcher (`RelayModeSelector`)**: Upgraded Settings (`托管节点与中继控制`) and the Unlock view (`解锁并启动本机节点`) to an explicit two-card selector matching first-run onboarding: **① Local Quickstart Relay** (`ws://127.0.0.1:9000` with automatic loopback) vs. **② Cross-Device Public Relay** (`wss://...` input with collapsible local-debug `ws://` loopback option), clearly marking the active mode and preserving pre-stop `a2a-node keys verify` and external-node conflict checks.
- **New Brand Logo & Light-Paper App/Tray Icons**: Replaced the placeholder brand icon across `Sidebar.svelte`, `OnboardingView.svelte`, `apps/desktop/src/assets/logo.png` (transparent-background pure-black `A` mark with dark-theme `filter: invert(1)`), all Tauri desktop app icons (`icon.png`, `128x128@2x.png`, `128x128.png`, `32x32.png`, `icon.ico`, `icon.icns` on a modern `#FAFAFA`/`#FFFFFF` rounded card), and `tray-normal.png` / `tray-paused.png` / `tray-pending.png`.

### Changed
- **Removed Desktop Demo Mode & Fake Data**: Deleted `apps/desktop/src/lib/demoData.ts` and all demo branches (`mode === "demo"`, `demoStore`, `simulateRequest`, `onboardTryDemo`, segmented demo/live switchers, and simulate command items). The desktop lifecycle now converges strictly to real states: 2-step first-run onboarding (with collapsible manual control-plane connect), clean unlock screen when stopped/initialized, live 3-pane workbench, and an honest connection prompt in non-Tauri browser preview. Updated Rust tray tooltips (`节点未启动` when stopped).
- **Sidebar & Topbar Visual Polish**: Refined `Sidebar.svelte` (`224px` expanded / `60px` collapsed with smooth grid transition, `34px` nav rows with `16px` icons and active left indicator bar, persistent centered Logo when collapsed, clickable bottom relay status card linking directly to Settings, and aligned theme/locale controls) and streamlined `Topbar.svelte`.
- **Version Alignment (`0.5.2`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.5.2` while keeping `spec/v0.2.1/` strictly untouched.

## [0.5.1] - 2026-12-28

### Added
- **Bundled Native Desktop Sidecars (`a2a-node`, `a2a-surface-worker`, `a2a-mcp`)**: Configured Tauri v2 `bundle.externalBin` in `apps/desktop/src-tauri/tauri.conf.json` and updated `.github/workflows/desktop.yml` (`linux-x64`, `windows-x64`, `macos-arm64`) to build and stage all three native binaries with zero `PATH` dependency. `a2a-node serve` now accepts `--surface-worker <path>` without requiring `--surface-root` at startup (validating fail-closed), enabling live folder mounting from the desktop UI.
- **Zero-CLI First-Run Onboarding & Managed Node Lifecycle**: Added `node_manager` in `a2a-desktop-core` and `OnboardingView` in `apps/desktop` supporting seamless 3-state detection (live external node auto-attach, 2-step first-run setup with memory-only `Zeroize` passphrase injected exclusively via `A2A_KEY_PASSPHRASE` env var + Local Quickstart or Cross-Device `wss://` mode, and one-click unlock for initialized nodes). Added managed child process tracking and cleanup on stop/tray exit, plus Settings controls for managed node stop/restart, relay URL switching, and one-click copyable `a2a-mcp` host JSON configuration.

### Changed
- **Unified Pause Copy**: Replaced legacy `紧急急停 / 急停` terminology across the desktop UI, Rust tray menu (`暂停节点` / `恢复连接` / `已暂停 (PAUSED)`), and embedded web console (`crates/a2a-node/src/ui/`) with friendlier `暂停 / 已暂停` copy while preserving underlying `/api/v1/control/kill` and `control.kill_switch_*` compatibility.
- **Version Alignment (`0.5.1`)**: Bumped Rust workspace crates, `apps/desktop`, `@a2a-link/sdk`, and bilingual documentation to `0.5.1` while keeping `spec/v0.2.1/` strictly untouched.

## [0.5.0] - 2026-12-28

### Added
- **Zero-Friction Setup, One-Time Pairing & Loopback Control API (`v0.5-1A`)**: Added `a2a-node setup` (interactive and `--non-interactive` wizard), time-bounded signed one-time pairing codes (`a2a-node pair create|accept|list|revoke`), `a2a-node peer revoke`, and a loopback-only (`127.0.0.1`/`::1`) HTTP Control API (`a2a-node control` / `serve --control-listen`) secured with `0600` 256-bit Bearer tokens (`control-api.json`), strict `Host`/`Origin` checks, Kill Switch, and SSE `/api/v1/audit/stream`.
- **Pluggable Controllable Compute / GPU Execution Surface (`v0.5-1B`)**: Added `crates/a2a-runtime/src/surfaces/compute.rs` (`ComputeSurfaceExecutor`, `<state-dir>/compute-surface.json` `a2a-compute-surface/v1`), `a2a-node compute list|register|remove`, and `serve --compute [--compute-job <id[,id...]>]` supporting allowlisted CPU/GPU/NPU/auto job templates with typed parameter validation, bound working directories, `A2A_*` env scrubbing, and hard timeout/output caps (zero shell execution).
- **Zero-Dependency Embedded Local Web Console (`v0.5-2`)**: Embedded static HTML/CSS/JS assets directly into `a2a-node` (`crates/a2a-node/src/ui/`, strict CSP `default-src 'self'`, zero Node/Electron runtime) launched via `a2a-node ui` or `a2a-node serve --ui`, providing Overview & Kill Switch, Peers & SVG-QR Pairing, Local Agents/Surfaces/Compute management, and Live Audit Timeline.
- **Cryptographic Single-Use Human Approval Gate (`v0.5-3`)**: Added `ApprovalTicket` (`x-a2a-link.approval_ticket/v1`) binding canonical JCS `request_hash`, 128-bit single-use `nonce`, and short `expires_at` (≤60s) with persistent replay protection (`approval-consumed-nonces.jsonl`), strict fail-closed timeouts/queue caps, real-time `a2a-node ui` / desktop approval banners, and CLI fallback (`serve --interactive-approval`).
- **Standalone Desktop Workbench (`apps/desktop`)**: Built a lightweight cross-platform desktop client on **Rust Tauri v2 + Svelte 5 + TypeScript** (`a2a-desktop-core`, excluded from the core Cargo workspace), featuring a 3-pane workbench (Approvals with `Y`/`N` shortcuts, Audit log, Trusted devices with QR pairing modal, Capabilities, and Settings), bilingual English/简体中文 switching, Light/Dark theme synced with the native window titlebar, system tray & OS notifications, offline Sample mode + live local `a2a-node` auto-discovery, and 3-platform CI installers (`.msi`/`.exe`, `.dmg`, `.AppImage`/`.deb`).
- **Unified `0.5.0` Release & Workflow Hardening (`v0.5-4`)**: Aligned workspace crates, `@a2a-link/sdk`, and `apps/desktop` to `0.5.0`, updated bilingual documentation, and hardened `.github/workflows/release.yml` and `.github/workflows/desktop.yml` against concurrent `gh release create` races when publishing `v*` tags.

## [0.4.0] - 2026-12-27

### Added
- **Native Cross-Platform Builds & 5-Platform Releases**: Removed default `aarch64-unknown-linux-musl` target from `.cargo/config.toml` (moved to `.cargo/config.musl.toml`), added Windows compatibility & CI job (`windows-latest`), and expanded `.github/workflows/release.yml` to build `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `macos-arm64`, and `macos-x86_64` archives (each bundling `a2a-node`, `a2a-mcp`, `a2a-surface-worker`, `README.md`, and `LICENSE`) plus `spec-v0.2.1` and `SHA256SUMS.txt`.
- **Reference Revocation Oracle & One-Command Compose Demo**: Added `a2a-node oracle` HTTP revocation server (`--issuer`, `--issuer-key`, `--admin-token-env`, `--allow-non-loopback`), `a2a-node serve --with-local-oracle`, and `docker compose up --build demo-relay demo-oracle demo-serve`.
- **Native `wss://` TLS, Per-Org Oracle Routing & Keepalive**: Enabled `tokio-tungstenite` `rustls-tls-webpki-roots`, added repeated/comma-separated `--revocation-oracle org=url` routing in `a2a-node serve`, added 25s WebSocket Ping keepalive and bounded exponential backoff (`1s..30s`) auto-reconnect, and added bounded transient timeout retry in `HttpRevocationOracle`.
- **Standalone `a2a-surface-worker` & 3-Layer `a2a-runtime` Decoupling**: Extracted `a2a-surface-worker` into a standalone minimal binary (`std` + `serde`/`serde_json` + Linux `libc` only, zero network/DB/keystore deps) with Linux `RLIMIT_AS`/`RLIMIT_CPU`/`RLIMIT_NOFILE` hard limits and a reserved Landlock hook; decoupled `a2a-runtime` into `kernel/`, `storage/`, and `surfaces/` (`SurfaceExecutor` trait).
- **Orca-Style Local Agent Discovery & Executor (BYOS)**: Added `a2a-node agents discover|select|custom`, `serve --agent`, and built-in/custom local CLI agent adapters (`codex`, `agy`, `gemini`, `opencode`, `claude`, `custom`) with direct `Command::new` execution, `A2A_*` secret scrubbing, timeout enforcement, and output byte caps.
- **Hot-Path Session AEAD, ConnectionPool & Client Proxy**: Wired `ConnectionPool`, `a2a-session-aead-v1`, `EncryptedOutbox`, `NodeClient`, `PersistentSessionClient`, `a2a-node client` loopback HTTP/stdio proxy, and `call --session` / `call --proxy` into `call`/`serve` (`hotpath_bench`: `370.3 req/s`, `76.3×` speedup vs cold CLI calls).
- **Cross-Device `a2a-mcp` Relay & CLI Attestation**: Added warm pooled `PersistentSessionClient` support, `--passphrase-env`, `--relay`, `--allow-relay-override`, `--allow-insecure-loopback`, `--pool-size`, `a2a_find(include_peers)`, and remote `a2a_call` (`list`/`read`/`ask`) in `a2a-mcp`; added `a2a-node call --data-scope / --attestation-file` and `serve --attestation-key`.
- **`@a2a-link/sdk@0.4.0` Packaging**: Added `sdk/typescript/LICENSE` (`MITNC-1.0`) and `files` / `prepack` configuration so `npm pack` emits compiled JS, `.d.ts` declarations, `README.md`, and `LICENSE` with zero runtime dependencies.

### Changed / Migration Notes
- `a2a-node surface-worker` subcommand was removed in favor of the standalone `a2a-surface-worker` binary (auto-located beside `a2a-node`, or overridden via `--surface-worker` / `$A2A_SURFACE_WORKER_BIN`).

## [0.3.0] - 2026-12-21

### Added
- **Wave 1–3**: Caller-signed `CapabilityGrant`, peer key pinning (`.pin`) + `KeyRotation` continuity, Relay 32-byte nonce challenges, O(1) WAL delivery cache, `ConnectionPool` + `a2a-session-aead-v1` + `A2RH` headers, 4-way concurrent HTTP(S) `HttpRevocationOracle`, scrypt + ChaCha20-Poly1305 encrypted `keys/keystore.json`, `SurfaceDescriptor v0.1`, `claimed` vs `attested` provenance, and sandboxed read-only data surface (`serve --surface-root`).
- **M0–M2 Baseline**: Frozen `a2a-protocol/v0.2.1` core (`82/82` conformance matrix), PostgreSQL conditional-write fencing (`a2a-adapter-postgres`), `BoundedPreAuthorization` (`V-06a`), L0 CLI (`a2a-node`), stdio `a2a-mcp`, and zero-runtime-dep TypeScript SDK (`@a2a-link/sdk`).
