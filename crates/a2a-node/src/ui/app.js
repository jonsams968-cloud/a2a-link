// A2A-Link Embedded Local Web Console (zero external runtime/CDN dependencies).
// Security invariants:
// - Token lives strictly in module closure memory (never URL query, cookie, or Web Storage).
// - All DOM rendering uses textContent / createElement (no HTML string sinks or dynamic code evaluation).
// - SSE streams use fetch() + ReadableStream with Authorization: Bearer header.

const SVG_NS = "http://www.w3.org/2000/svg";

// --- State ---
let authToken = "";
let activeTab = "overview";
let sseAbort = null;
let sseReconnectTimer = null;
let lastAuditSeq = 0;
let surfaceRootsDraft = [];
let auditRows = [];
let currentAgents = [];
let toastTimer = null;
let pendingApprovals = [];
let approvalSyncedAtMs = 0;
let approvalCountdownTimer = null;
const submittingApprovalIds = new Set();
const approvalCardNodes = new Map();
let approvalCountBadgeNode = null;
let approvalListNode = null;

// Extension registry for Stage 3 (v0.5-3 Approval Gate) live SSE events.
const sseEventHandlers = {
  audit: handleAuditSseEvent,
  approval: handleApprovalSseEvent,
};

// --- DOM Helpers ---
const $ = (id) => document.getElementById(id);

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showToast(message, isError = false) {
  const bar = $("toast-bar");
  bar.textContent = message;
  bar.classList.toggle("is-error", isError);
  bar.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    bar.hidden = true;
  }, 4000);
}

function setBadge(node, text, tone) {
  node.textContent = text;
  node.classList.remove("is-ok", "is-warn", "is-danger");
  if (tone) node.classList.add(tone);
}

// --- API Client ---
async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (authToken) {
    headers.set("Authorization", `Bearer ${authToken}`);
  }
  if (options.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    cache: "no-store",
    credentials: "omit",
  });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = { error: `HTTP ${resp.status}` };
  }
  if (!resp.ok) {
    if (resp.status === 401 && authToken) {
      signOut("会话令牌无效或已变更，请重新输入。");
    }
    throw new Error(data && data.error ? data.error : `HTTP ${resp.status}`);
  }
  return data;
}

// --- Auth & Bootstrap ---
async function tryBootstrapFromHash() {
  const rawHash = window.location.hash || "";
  if (!rawHash.startsWith("#")) return false;
  // Strip fragment from URL bar/history immediately before any network call.
  history.replaceState(null, "", window.location.pathname + window.location.search);
  const params = new URLSearchParams(rawHash.slice(1));
  const code = params.get("code");
  if (!code) return false;
  try {
    const resp = await fetch("/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
      cache: "no-store",
      credentials: "omit",
    });
    if (!resp.ok) return false;
    const data = await resp.json();
    if (data && typeof data.token === "string" && data.token.length > 0) {
      authToken = data.token;
      await enterConsole();
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

async function enterConsole() {
  $("auth-error").hidden = true;
  $("auth-gate").hidden = true;
  $("app-main").hidden = false;
  $("topbar-status").hidden = false;
  await refreshAll();
  startAuditSse();
}

function signOut(message) {
  authToken = "";
  stopAuditSse();
  lastAuditSeq = 0;
  auditRows = [];
  pendingApprovals = [];
  submittingApprovalIds.clear();
  approvalCardNodes.clear();
  approvalCountBadgeNode = null;
  approvalListNode = null;
  if (approvalCountdownTimer) {
    clearInterval(approvalCountdownTimer);
    approvalCountdownTimer = null;
  }
  syncApprovalDom();
  $("app-main").hidden = true;
  $("topbar-status").hidden = true;
  $("auth-gate").hidden = false;
  $("token-input").value = "";
  $("topbar-org").textContent = "未认证 · Loopback Control Plane";
  if (message) {
    $("auth-error").textContent = message;
    $("auth-error").hidden = false;
  }
}

// --- Refresh All Panels ---
async function refreshAll() {
  try {
    await Promise.all([
      loadStatus(),
      loadApprovals(),
      loadPeersAndPairings(),
      loadAgents(),
      loadSurfaces(),
      loadCompute(),
      loadAudit(),
    ]);
  } catch (err) {
    showToast(err.message || "刷新失败", true);
  }
}

// --- Stage 3: Live Human Approval Gate Banner ---
async function loadApprovals() {
  const data = await apiFetch("/api/v1/approvals");
  applyPendingApprovals(data.pending || []);
}

function handleApprovalSseEvent(payload) {
  if (!payload || !Array.isArray(payload.pending)) return;
  applyPendingApprovals(payload.pending);
}

function applyPendingApprovals(items) {
  pendingApprovals = Array.isArray(items) ? items : [];
  approvalSyncedAtMs = Date.now();
  if (approvalCountdownTimer) {
    clearInterval(approvalCountdownTimer);
    approvalCountdownTimer = null;
  }
  syncApprovalDom();
  updateApprovalCountdowns();
  if (pendingApprovals.length > 0) {
    approvalCountdownTimer = setInterval(updateApprovalCountdowns, 1000);
  }
}

function computeRemainingSeconds(item) {
  const elapsed = Math.max(0, Date.now() - approvalSyncedAtMs);
  const baseMs =
    typeof item.remaining_ms === "number"
      ? item.remaining_ms
      : Math.max(0, Date.parse(item.expires_at || "") - Date.now());
  return Math.max(0, Math.ceil((baseMs - elapsed) / 1000));
}

function updateApprovalCountdowns() {
  for (const item of pendingApprovals) {
    const entry = approvalCardNodes.get(item.approval_id);
    if (!entry) continue;
    const secs = computeRemainingSeconds(item);
    setBadge(entry.countdownBadge, `剩余倒计时 ${secs}s`, secs <= 10 ? "is-danger" : "is-warn");
  }
}

function setApprovalButtonsDisabled(entry, disabled) {
  entry.allowBtn.disabled = disabled;
  entry.denyBtn.disabled = disabled;
}

function buildApprovalCard(item) {
  const card = el("div", "approval-item");
  card.dataset.approvalId = item.approval_id;
  const rowHead = el("div", "approval-head");
  rowHead.appendChild(
    el("strong", "", `${item.operation || "compute.run_job"} · ${item.job_id || "-"}`)
  );
  const secs = computeRemainingSeconds(item);
  const countdownBadge = el(
    "span",
    `badge ${secs <= 10 ? "is-danger" : "is-warn"}`,
    `剩余倒计时 ${secs}s`
  );
  rowHead.appendChild(countdownBadge);
  card.appendChild(rowHead);

  card.appendChild(
    el(
      "div",
      "mono muted",
      `调用方: ${item.caller_org_id || "-"} · ${item.caller_principal_id || "-"} / ${
        item.caller_harness_id || "-"
      } (${item.caller_instance_id || "-"}) · 设备: ${item.device || "-"}${
        item.device_label ? ` (${item.device_label})` : ""
      }`
    )
  );

  card.appendChild(
    el(
      "div",
      "mono muted",
      `approval_id: ${item.approval_id} · request_hash: ${item.request_hash || "-"}`
    )
  );

  card.appendChild(
    el("pre", "approval-params", JSON.stringify(item.params_summary || {}, null, 2))
  );

  const actions = el("div", "row-actions");
  const allowBtn = el("button", "btn btn-success btn-sm", "允许一次");
  allowBtn.type = "button";
  const denyBtn = el("button", "btn btn-danger btn-sm", "拒绝");
  denyBtn.type = "button";

  const entry = { card, countdownBadge, allowBtn, denyBtn };
  const submitDecision = async (decision) => {
    if (submittingApprovalIds.has(item.approval_id)) return;
    submittingApprovalIds.add(item.approval_id);
    setApprovalButtonsDisabled(entry, true);
    try {
      await apiFetch("/api/v1/approvals/decide", {
        method: "POST",
        body: {
          approval_id: item.approval_id,
          decision,
          reason: decision === "deny" ? "rejected in local web console" : undefined,
        },
      });
      showToast(
        decision === "allow_once"
          ? `已签名放行一次性票据 (${item.job_id})`
          : `已拒绝操作 (${item.job_id})`
      );
      submittingApprovalIds.delete(item.approval_id);
      await Promise.all([loadApprovals(), loadStatus(), loadAudit()]);
    } catch (err) {
      submittingApprovalIds.delete(item.approval_id);
      setApprovalButtonsDisabled(entry, false);
      showToast(err.message || "审批提交失败", true);
      await loadApprovals();
    }
  };

  allowBtn.addEventListener("click", () => submitDecision("allow_once"));
  denyBtn.addEventListener("click", () => submitDecision("deny"));
  actions.appendChild(allowBtn);
  actions.appendChild(denyBtn);
  card.appendChild(actions);
  return entry;
}

function syncApprovalDom() {
  const slot = $("approval-gate-slot");
  if (!authToken || pendingApprovals.length === 0) {
    slot.hidden = true;
    clearNode(slot);
    approvalCardNodes.clear();
    approvalCountBadgeNode = null;
    approvalListNode = null;
    return;
  }
  slot.hidden = false;

  if (!approvalListNode || !approvalCountBadgeNode) {
    clearNode(slot);
    const head = el("div", "card-head");
    const titleWrap = el("div");
    titleWrap.appendChild(el("h2", "", "跨节点高敏操作待审批（Approval Gate）"));
    titleWrap.appendChild(
      el(
        "p",
        "muted",
        "单次票据仅绑定本次调用方与规范化参数摘要；超时、拒绝或断连均严格 fail-closed 阻断。"
      )
    );
    head.appendChild(titleWrap);
    approvalCountBadgeNode = el("span", "badge is-warn", "");
    head.appendChild(approvalCountBadgeNode);
    slot.appendChild(head);
    approvalListNode = el("div", "approval-list");
    slot.appendChild(approvalListNode);
  }

  approvalCountBadgeNode.textContent = `待审批 ${pendingApprovals.length} 项`;
  const nextIds = new Set(pendingApprovals.map((item) => item.approval_id));
  for (const [id, entry] of approvalCardNodes.entries()) {
    if (!nextIds.has(id)) {
      entry.card.remove();
      approvalCardNodes.delete(id);
      submittingApprovalIds.delete(id);
    }
  }
  for (const item of pendingApprovals) {
    let entry = approvalCardNodes.get(item.approval_id);
    if (!entry) {
      entry = buildApprovalCard(item);
      approvalCardNodes.set(item.approval_id, entry);
      approvalListNode.appendChild(entry.card);
    }
    setApprovalButtonsDisabled(entry, submittingApprovalIds.has(item.approval_id));
  }
}

// --- Panel 1: Overview & Kill Switch ---
async function loadStatus() {
  const data = await apiFetch("/api/v1/status");
  const node = data.node || {};
  const relay = data.relay || {};
  const oracle = data.oracle || {};
  const ks = data.kill_switch || {};
  const sessions = data.sessions || {};
  const counts = data.counts || {};

  $("topbar-org").textContent = `${node.org_id || "-"} · ${node.principal_id || "-"} / ${node.harness_id || "-"}`;

  const relayState = relay.state || "unknown";
  const relayTone =
    relayState === "connected"
      ? "is-ok"
      : relayState === "paused" || relayState === "disconnected"
        ? "is-danger"
        : "is-warn";
  setBadge($("pill-relay"), `Relay: ${relayState}`, relayTone);
  setBadge(
    $("pill-kill"),
    ks.active ? "已暂停 (PAUSED)" : "运行中 (ACTIVE)",
    ks.active ? "is-danger" : "is-ok"
  );

  $("kill-switch-card").classList.toggle("is-paused", Boolean(ks.active));
  setBadge(
    $("kill-badge"),
    ks.active ? "已暂停 / PAUSED" : "正常放行 / ACTIVE",
    ks.active ? "is-danger" : "is-ok"
  );
  $("btn-kill").disabled = Boolean(ks.active);
  $("btn-resume").disabled = !ks.active;
  $("kill-meta").textContent = ks.active
    ? `原因: ${ks.reason || "手动触发"} · 更新于 ${ks.updated_at || "-"}`
    : `上次变更: ${ks.updated_at || "未触发过暂停"}`;

  renderKv($("kv-identity"), [
    ["Org ID", node.org_id],
    ["Principal", node.principal_id],
    ["Harness", node.harness_id],
    ["Network", node.network_id],
    ["Key ID", node.org_key_id],
    ["Fingerprint", node.org_key_fingerprint],
    ["Capability Cards", node.cards_count],
  ]);

  renderKv($("kv-health"), [
    ["Relay Configured", relay.configured ? "yes" : "no"],
    ["Relay State", relayState],
    ["Relay URL", relay.relay_url || "-"],
    ["Reconnect Attempts", relay.reconnect_attempts ?? 0],
    ["Relay Last Error", relay.last_error || "-"],
    ["Oracle Mode", oracle.with_local_oracle ? "local + configured" : oracle.configured ? "external" : "none"],
    ["Oracle Endpoints", (oracle.endpoints || []).join(", ") || oracle.local_oracle_url || "-"],
  ]);

  renderKv($("kv-counts"), [
    ["Active Sessions", sessions.active_server_sessions ?? 0],
    ["Trusted Peers", counts.peers ?? 0],
    ["Selected Agents", counts.selected_agents ?? 0],
    ["Surface Roots", counts.surface_roots ?? 0],
    ["Compute Jobs", counts.compute_jobs ?? 0],
    ["Pending Approvals", counts.pending_approvals ?? 0],
  ]);
}

function renderKv(dl, pairs) {
  clearNode(dl);
  for (const [label, value] of pairs) {
    dl.appendChild(el("dt", "", label));
    dl.appendChild(el("dd", "", value === undefined || value === null ? "-" : String(value)));
  }
}

async function engageKillSwitch() {
  const reason = $("kill-reason").value.trim();
  const payload = reason ? { reason } : {};
  const res = await apiFetch("/api/v1/control/kill", { method: "POST", body: payload });
  showToast(`已暂停节点，清理活跃会话 ${res.invalidated_sessions ?? 0} 个`);
  await loadStatus();
}

async function resumeNode() {
  await apiFetch("/api/v1/control/resume", { method: "POST", body: {} });
  showToast("已恢复节点连接");
  await loadStatus();
}

// --- Panel 2: Peers & Pairing ---
async function loadPeersAndPairings() {
  const [peersData, pairingsData] = await Promise.all([
    apiFetch("/api/v1/peers"),
    apiFetch("/api/v1/pairings"),
  ]);
  renderPeers(peersData.peers || []);
  renderPairings(pairingsData.pairings || []);
}

function renderPeers(peers) {
  const tbody = $("peers-tbody");
  clearNode(tbody);
  if (peers.length === 0) {
    const tr = el("tr");
    const td = el("td", "muted", "暂无已信任对端设备。");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const peer of peers) {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", peer.org_id));
    tr.appendChild(el("td", "", `${peer.principal_id || "-"} / ${peer.harness_id || "-"}`));
    tr.appendChild(el("td", "mono", peer.key_fingerprint || "-"));

    const surfTd = el("td");
    const flags = [];
    if (peer.surface_descriptor) flags.push("Files");
    if (peer.agent_surface) flags.push(`Agents(${(peer.agent_surface.selected_agents || []).length})`);
    if (peer.compute_surface) flags.push(`Compute(${(peer.compute_surface.jobs || []).length})`);
    surfTd.textContent = flags.length ? flags.join(" · ") : `Cards(${peer.cards_count ?? 0})`;
    tr.appendChild(surfTd);

    const actTd = el("td");
    const btn = el("button", "btn btn-danger btn-sm", "撤销信任");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      try {
        await apiFetch("/api/v1/peers/revoke", { method: "POST", body: { org_id: peer.org_id } });
        showToast(`已撤销对端 ${peer.org_id}`);
        await Promise.all([loadPeersAndPairings(), loadStatus()]);
      } catch (err) {
        showToast(err.message, true);
      }
    });
    actTd.appendChild(btn);
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

function renderPairings(pairings) {
  const tbody = $("pairings-tbody");
  clearNode(tbody);
  if (pairings.length === 0) {
    const tr = el("tr");
    const td = el("td", "muted", "暂无配对记录。");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const item of pairings) {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", item.pairing_id));
    tr.appendChild(el("td", "", item.kind));
    tr.appendChild(el("td", "", item.expired && item.status === "pending" ? "expired" : item.status));
    tr.appendChild(el("td", "mono", item.expires_at));
    tr.appendChild(el("td", "mono", item.peer_org_id || "-"));
    const actTd = el("td");
    if (item.status === "pending" && !item.expired) {
      const btn = el("button", "btn btn-ghost btn-sm", "撤销");
      btn.type = "button";
      btn.addEventListener("click", async () => {
        try {
          await apiFetch("/api/v1/pairings/revoke", {
            method: "POST",
            body: { pairing_id: item.pairing_id },
          });
          showToast(`已撤销配对 ${item.pairing_id}`);
          await loadPeersAndPairings();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actTd.appendChild(btn);
    } else {
      actTd.textContent = "-";
    }
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

async function createPairingOffer() {
  const ttl = $("pair-ttl").value;
  const allowLoopback = $("pair-create-loopback").checked;
  const res = await apiFetch("/api/v1/pairings/create", {
    method: "POST",
    body: { ttl, allow_insecure_loopback: allowLoopback },
  });
  $("pair-offer-result").hidden = false;
  $("pair-offer-meta").textContent = `ID: ${res.pairing_id} · 过期: ${res.expires_at}`;
  $("pair-offer-code").value = res.code;
  renderQrInto($("pair-offer-qr"), res.code);
  await loadPeersAndPairings();
  showToast("一次性配对码已生成");
}

async function acceptPairingCode() {
  const code = $("pair-accept-input").value.trim();
  if (!code) {
    showToast("请先粘贴配对码", true);
    return;
  }
  const allowLoopback = $("pair-accept-loopback").checked;
  const res = await apiFetch("/api/v1/pairings/accept", {
    method: "POST",
    body: { code, allow_insecure_loopback: allowLoopback },
  });
  $("pair-accept-result").hidden = false;
  $("pair-accept-meta").textContent = `已信任 ${res.peer_org_id}（类型: ${res.kind}，导入卡片: ${res.imported_cards ?? 0}）`;
  const hasAck = typeof res.ack_code === "string" && res.ack_code.length > 0;
  $("pair-ack-code").hidden = !hasAck;
  $("btn-copy-ack").hidden = !hasAck;
  if (hasAck) {
    $("pair-ack-code").value = res.ack_code;
    renderQrInto($("pair-ack-qr"), res.ack_code);
  } else {
    clearNode($("pair-ack-qr"));
  }
  $("pair-accept-input").value = "";
  await Promise.all([loadPeersAndPairings(), loadStatus()]);
  showToast(`已成功配对 ${res.peer_org_id}`);
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`已复制${label}`);
  } catch {
    showToast("浏览器未授权剪贴板，请手动全选复制", true);
  }
}

// --- Panel 3: Agents, File Surfaces, Compute Templates ---
async function loadAgents() {
  const data = await apiFetch("/api/v1/agents");
  currentAgents = data.agents || [];
  $("agent-workdir").value = data.allowed_workdir || "";
  const defaultId = data.default_agent || "";
  const tbody = $("agents-tbody");
  clearNode(tbody);
  if (currentAgents.length === 0) {
    const tr = el("tr");
    const td = el("td", "muted", "未探测到本机 CLI Agent。");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const agent of currentAgents) {
    const tr = el("tr");
    const isCustomPlaceholder = agent.id === "custom" && !agent.installed && !agent.selected;

    const selTd = el("td");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = Boolean(agent.selected);
    cb.disabled = isCustomPlaceholder;
    cb.dataset.agentSelect = agent.id;
    selTd.appendChild(cb);
    tr.appendChild(selTd);

    const defTd = el("td");
    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "default-agent";
    radio.value = agent.id;
    radio.disabled = isCustomPlaceholder;
    radio.checked = agent.id === defaultId || Boolean(agent.default);
    defTd.appendChild(radio);
    tr.appendChild(defTd);

    const nameTd = el("td");
    nameTd.appendChild(el("div", "", agent.display_name || agent.id));
    nameTd.appendChild(el("div", "mono muted", agent.id));
    if (isCustomPlaceholder) {
      nameTd.appendChild(
        el("div", "muted", "占位引导项：请先通过 CLI `a2a-node agents custom add` 注册后选择")
      );
    }
    tr.appendChild(nameTd);

    const readyTd = el("td");
    const badge = el("span", "badge", agent.readiness || (agent.installed ? "installed" : "missing"));
    if (agent.readiness === "ready") badge.classList.add("is-ok");
    else if (agent.installed) badge.classList.add("is-warn");
    readyTd.appendChild(badge);
    tr.appendChild(readyTd);

    tr.appendChild(el("td", "mono", agent.version || "-"));
    tbody.appendChild(tr);
  }
}

async function saveAgents() {
  const checked = Array.from(document.querySelectorAll("input[data-agent-select]:checked")).map(
    (n) => n.dataset.agentSelect
  );
  const workdir = $("agent-workdir").value.trim();
  const defNode = document.querySelector('input[name="default-agent"]:checked');
  const defaultAgent = defNode && checked.includes(defNode.value) ? defNode.value : checked[0];
  const body = { selected_agents: checked };
  if (defaultAgent) body.default_agent = defaultAgent;
  if (workdir) body.allowed_workdir = workdir;
  const res = await apiFetch("/api/v1/agents/select", { method: "POST", body });
  showToast(res.live_reloaded ? "Agent 配置已保存并热加载" : "Agent 配置已保存");
  await Promise.all([loadAgents(), loadStatus()]);
}

async function clearAgents() {
  const res = await apiFetch("/api/v1/agents/select", { method: "POST", body: { clear: true } });
  showToast(res.live_reloaded ? "已清空暴露 Agent 并热加载" : "已清空暴露 Agent");
  await Promise.all([loadAgents(), loadStatus()]);
}

async function loadSurfaces() {
  const data = await apiFetch("/api/v1/surfaces");
  surfaceRootsDraft = [...(data.surface_roots || [])];
  $("surface-max-bytes").value = data.max_output_bytes ?? "";
  $("surface-timeout-ms").value = data.timeout_ms ?? "";
  setBadge(
    $("worker-badge"),
    data.worker_available ? "Worker 就绪" : "Worker 未找到",
    data.worker_available ? "is-ok" : "is-warn"
  );
  const desc = data.surface_descriptor;
  $("surface-descriptor-meta").textContent = desc
    ? `已签发 SurfaceDescriptor: ${desc.descriptor_id || "-"} · mode=${desc.mode || "-"} · expires=${desc.expires_at || "-"}`
    : "当前未启用只读目录描述符";
  renderSurfaceRootsList();
}

function renderSurfaceRootsList() {
  const list = $("surface-roots-list");
  clearNode(list);
  if (surfaceRootsDraft.length === 0) {
    list.appendChild(el("li", "muted", "暂未配置只读目录白名单。"));
    return;
  }
  surfaceRootsDraft.forEach((root, idx) => {
    const li = el("li", "chip-item");
    li.appendChild(el("span", "", root));
    const btn = el("button", "btn btn-ghost btn-sm", "移除");
    btn.type = "button";
    btn.addEventListener("click", () => {
      surfaceRootsDraft.splice(idx, 1);
      renderSurfaceRootsList();
    });
    li.appendChild(btn);
    list.appendChild(li);
  });
}

function addSurfaceRootDraft() {
  const val = $("surface-root-input").value.trim();
  if (!val) return;
  if (!surfaceRootsDraft.includes(val)) {
    surfaceRootsDraft.push(val);
    renderSurfaceRootsList();
  }
  $("surface-root-input").value = "";
}

async function saveSurfaces() {
  const body = { surface_roots: surfaceRootsDraft };
  const maxBytes = Number.parseInt($("surface-max-bytes").value, 10);
  const timeoutMs = Number.parseInt($("surface-timeout-ms").value, 10);
  if (Number.isFinite(maxBytes) && maxBytes > 0) body.max_output_bytes = maxBytes;
  if (Number.isFinite(timeoutMs) && timeoutMs > 0) body.timeout_ms = timeoutMs;
  const res = await apiFetch("/api/v1/surfaces", { method: "PUT", body });
  showToast(res.live_reloaded ? "目录白名单已保存并热加载" : "目录白名单已保存");
  await Promise.all([loadSurfaces(), loadStatus()]);
}

async function loadCompute() {
  const data = await apiFetch("/api/v1/compute");
  const jobs = data.jobs || [];
  setBadge(
    $("compute-badge"),
    data.active_on_node
      ? `节点已挂载 (${jobs.length})`
      : data.configured
        ? `已注册 ${jobs.length} 项（待 serve --compute 启用）`
        : "未配置",
    data.active_on_node ? "is-ok" : data.configured ? "is-warn" : ""
  );
  const tbody = $("compute-tbody");
  clearNode(tbody);
  if (jobs.length === 0) {
    const tr = el("tr");
    const td = el("td", "muted", "暂未在 compute-surface.json 注册算力模板。");
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const job of jobs) {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", job.id));
    tr.appendChild(el("td", "", job.device_label ? `${job.device} (${job.device_label})` : job.device));

    const polTd = el("td");
    const polBadge = el(
      "span",
      `badge ${job.approval_policy === "read_only_controlled" ? "is-ok" : "is-warn"}`,
      job.approval_policy
    );
    polTd.appendChild(polBadge);
    tr.appendChild(polTd);

    const readyTd = el("td");
    readyTd.appendChild(
      el("span", `badge ${job.ready ? "is-ok" : "is-danger"}`, job.ready ? "ready" : "invalid")
    );
    tr.appendChild(readyTd);

    tr.appendChild(el("td", "mono", `${job.timeout_ms}ms / ${job.max_output_bytes}B`));

    const paramsText =
      job.params && job.params.length
        ? job.params.map((p) => `${p.name}:${p.param_type}${p.required ? "*" : ""}`).join(", ")
        : "-";
    tr.appendChild(el("td", "mono", paramsText));
    tr.appendChild(el("td", "", job.description || "-"));
    tbody.appendChild(tr);
  }
}

// --- Panel 4: Audit Log & SSE ---
async function loadAudit() {
  const data = await apiFetch("/api/v1/audit?verify=true&limit=200&order=desc");
  auditRows = data.events || [];
  lastAuditSeq = auditRows.reduce((max, item) => Math.max(max, item.sequence || 0), 0);
  setBadge(
    $("audit-chain-badge"),
    data.verified ? "签名链完整 · Verified" : "签名链异常",
    data.verified ? "is-ok" : "is-danger"
  );
  $("audit-summary-text").textContent = `总事件: ${data.total_events ?? auditRows.length} · 链尾哈希: ${
    data.last_event_hash ? `${String(data.last_event_hash).slice(0, 18)}...` : "-"
  }`;
  renderAuditTable();
}

function handleAuditSseEvent(payload) {
  if (!payload || !payload.event) return;
  const seq = payload.sequence || 0;
  if (seq > lastAuditSeq) lastAuditSeq = seq;
  if (!auditRows.some((r) => r.sequence === seq)) {
    auditRows.unshift(payload);
    if (auditRows.length > 200) auditRows.pop();
    setBadge($("audit-chain-badge"), "签名链完整 · Verified", "is-ok");
    $("audit-summary-text").textContent = `实时流已同步至序号 #${lastAuditSeq}`;
    renderAuditTable();
  }
}

function renderAuditTable() {
  const kind = $("audit-filter-kind").value;
  const q = $("audit-filter-text").value.trim().toLowerCase();
  const tbody = $("audit-tbody");
  clearNode(tbody);
  const filtered = auditRows.filter((row) => {
    const ev = row.event || {};
    const name = ev.event_name || "";
    if (kind === "approval" && !name.startsWith("approval.")) return false;
    if (kind === "policy" && !name.startsWith("policy.") && !name.startsWith("cap.")) return false;
    if (kind === "control" && !name.startsWith("control.")) return false;
    if (kind === "pairing" && !name.startsWith("peer.")) return false;
    if (!q) return true;
    const actor = ev.actor || {};
    const haystack = [
      name,
      ev.task_id || "",
      ev.trace_id || "",
      actor.org_id || "",
      actor.principal_id || "",
      actor.harness_id || "",
      row.receipt ? `${row.receipt.task_state} ${row.receipt.error_code || ""}` : "",
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(q);
  });

  if (filtered.length === 0) {
    const tr = el("tr");
    const td = el("td", "muted", "暂无匹配的审计事件。");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const row of filtered) {
    const ev = row.event || {};
    const actor = ev.actor || {};
    const tr = el("tr");
    tr.appendChild(el("td", "mono", row.sequence ?? "-"));
    tr.appendChild(el("td", "mono", ev.occurred_at || "-"));
    tr.appendChild(el("td", "mono", ev.event_name || "-"));
    tr.appendChild(
      el("td", "mono", `${actor.org_id || "-"} / ${actor.principal_id || "-"} (${actor.harness_id || "-"})`)
    );

    const outcomeTd = el("td");
    if (row.receipt) {
      const ok = row.receipt.task_state === "succeeded";
      const label = row.receipt.error_code
        ? `${row.receipt.task_state}: ${row.receipt.error_code}`
        : row.receipt.task_state;
      outcomeTd.appendChild(el("span", `badge ${ok ? "is-ok" : "is-danger"}`, label));
    } else {
      outcomeTd.textContent = ev.retention_class || "recorded";
    }
    tr.appendChild(outcomeTd);

    tr.appendChild(el("td", "mono", ev.task_id || ev.trace_id || "-"));
    tbody.appendChild(tr);
  }
}

function stopAuditSse() {
  if (sseReconnectTimer) {
    clearTimeout(sseReconnectTimer);
    sseReconnectTimer = null;
  }
  if (sseAbort) {
    sseAbort.abort();
    sseAbort = null;
  }
  setBadge($("pill-sse"), "SSE: 离线", "");
}

async function startAuditSse() {
  stopAuditSse();
  if (!authToken) return;
  sseAbort = new AbortController();
  const signal = sseAbort.signal;
  try {
    const resp = await fetch(`/api/v1/audit/stream?after_seq=${lastAuditSeq}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${authToken}` },
      cache: "no-store",
      credentials: "omit",
      signal,
    });
    if (resp.status === 401) {
      signOut("会话令牌无效或已变更，请重新输入。");
      return;
    }
    if (!resp.ok || !resp.body) {
      throw new Error(`SSE HTTP ${resp.status}`);
    }
    setBadge($("pill-sse"), "SSE: 实时监听", "is-ok");
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let eventName = "message";
    let dataLines = [];

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let nl;
      while ((nl = buffer.indexOf("\n")) !== -1) {
        const rawLine = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
        if (line === "") {
          if (dataLines.length > 0) {
            const rawData = dataLines.join("\n");
            try {
              const parsed = JSON.parse(rawData);
              const handler = sseEventHandlers[eventName];
              if (handler) handler(parsed);
              else if (eventName === "error") {
                setBadge($("audit-chain-badge"), "审计流校验失败", "is-danger");
              }
            } catch {
              // Ignore malformed SSE frame JSON.
            }
          }
          eventName = "message";
          dataLines = [];
        } else if (line.startsWith(":")) {
          // Heartbeat comment.
        } else if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
    }
    if (!signal.aborted) {
      throw new Error("SSE stream closed by server");
    }
  } catch (err) {
    if (signal.aborted || !authToken) return;
    setBadge($("pill-sse"), "SSE: 重连中", "is-warn");
    sseReconnectTimer = setTimeout(() => {
      if (authToken) startAuditSse();
    }, 3000);
  }
}

// --- Pure ES Module QR Code Model 2 Encoder (Byte Mode, ECC Level L, V1..V40) ---
const QR_GF_EXP = new Uint8Array(512);
const QR_GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    QR_GF_EXP[i] = x;
    QR_GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) QR_GF_EXP[i] = QR_GF_EXP[i - 255];
})();

function qrGfMul(a, b) {
  return a === 0 || b === 0 ? 0 : QR_GF_EXP[QR_GF_LOG[a] + QR_GF_LOG[b]];
}

function qrRsGenPoly(ecLen) {
  let poly = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = QR_GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= qrGfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function qrRsEncode(data, ecLen) {
  const gen = qrRsGenPoly(ecLen);
  const res = new Uint8Array(data.length + ecLen);
  res.set(data, 0);
  for (let i = 0; i < data.length; i++) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j++) {
        res[i + j] ^= qrGfMul(gen[j], coef);
      }
    }
  }
  return res.slice(data.length);
}

// Level L table: [ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] for versions 1..40.
const QR_L_TABLE = [
  null,
  [7, 1, 19, 0, 0], [10, 1, 34, 0, 0], [15, 1, 55, 0, 0], [20, 1, 80, 0, 0],
  [26, 1, 108, 0, 0], [18, 2, 68, 0, 0], [20, 2, 78, 0, 0], [24, 2, 97, 0, 0],
  [30, 2, 116, 0, 0], [18, 2, 68, 2, 69], [20, 4, 81, 0, 0], [24, 2, 92, 2, 93],
  [26, 4, 107, 0, 0], [30, 3, 115, 1, 116], [22, 5, 87, 1, 88], [24, 5, 98, 1, 99],
  [28, 1, 107, 5, 108], [30, 5, 120, 1, 121], [28, 3, 113, 4, 114], [28, 3, 107, 5, 108],
  [28, 4, 116, 4, 117], [28, 2, 111, 7, 112], [30, 4, 121, 5, 122], [30, 6, 117, 4, 118],
  [26, 8, 106, 4, 107], [28, 10, 114, 2, 115], [30, 8, 122, 4, 123], [30, 3, 117, 10, 118],
  [30, 7, 116, 7, 117], [30, 5, 115, 10, 116], [30, 13, 115, 3, 116], [30, 17, 115, 0, 0],
  [30, 17, 115, 1, 116], [30, 13, 115, 6, 116], [30, 12, 121, 7, 122], [30, 6, 121, 14, 122],
  [30, 17, 122, 4, 123], [30, 4, 122, 18, 123], [30, 20, 117, 4, 118], [30, 19, 118, 6, 119],
];

const QR_REMAINDER_BITS = [
  0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 3, 3, 3, 3, 3, 3, 3,
  4, 4, 4, 4, 4, 4, 4, 3, 3, 3, 3, 3, 3, 3, 0, 0, 0, 0, 0, 0,
];

function qrAlignmentCoords(ver) {
  if (ver === 1) return [];
  const size = ver * 4 + 17;
  const count = Math.floor(ver / 7) + 2;
  const step = ver === 32 ? 26 : Math.ceil((size - 13) / (count - 1) / 2) * 2;
  const coords = [6];
  for (let i = 1; i < count; i++) {
    coords.push(size - 7 - (count - 1 - i) * step);
  }
  return coords;
}

function qrBchDigit(d) {
  let digit = 0;
  while (d !== 0) {
    digit++;
    d >>>= 1;
  }
  return digit;
}

function qrFormatBits(mask) {
  // ECC Level L = 01 (bits 01 << 3 | mask)
  const data = (1 << 3) | mask;
  let d = data << 10;
  const poly = 0x537;
  while (qrBchDigit(d) - qrBchDigit(poly) >= 0) {
    d ^= poly << (qrBchDigit(d) - qrBchDigit(poly));
  }
  return ((data << 10) | d) ^ 0x5412;
}

function qrVersionBits(ver) {
  let d = ver << 12;
  const poly = 0x1f25;
  while (qrBchDigit(d) - qrBchDigit(poly) >= 0) {
    d ^= poly << (qrBchDigit(d) - qrBchDigit(poly));
  }
  return (ver << 12) | d;
}

function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  let ver = 0;
  for (let v = 1; v <= 40; v++) {
    const [, b1, d1, b2, d2] = QR_L_TABLE[v];
    const totalDataBytes = b1 * d1 + b2 * d2;
    const countBits = v < 10 ? 8 : 16;
    const neededBits = 4 + countBits + bytes.length * 8;
    if (neededBits <= totalDataBytes * 8) {
      ver = v;
      break;
    }
  }
  if (!ver) return null;

  const [ecLen, b1, d1, b2, d2] = QR_L_TABLE[ver];
  const totalDataBytes = b1 * d1 + b2 * d2;
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, ver < 10 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const capBits = totalDataBytes * 8;
  for (let i = 0; i < 4 && bits.length < capBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  let padIdx = 0;
  while (bits.length < capBits) {
    pushBits(padIdx % 2 === 0 ? 0xec : 0x11, 8);
    padIdx++;
  }

  const dataBytes = new Uint8Array(totalDataBytes);
  for (let i = 0; i < totalDataBytes; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    dataBytes[i] = v;
  }

  const blocks = [];
  const ecs = [];
  let offset = 0;
  for (let i = 0; i < b1 + b2; i++) {
    const len = i < b1 ? d1 : d2;
    const slice = dataBytes.slice(offset, offset + len);
    offset += len;
    blocks.push(slice);
    ecs.push(qrRsEncode(slice, ecLen));
  }

  const stream = [];
  const maxD = Math.max(d1, d2);
  for (let i = 0; i < maxD; i++) {
    for (const blk of blocks) {
      if (i < blk.length) {
        for (let b = 7; b >= 0; b--) stream.push((blk[i] >>> b) & 1);
      }
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (const ec of ecs) {
      for (let b = 7; b >= 0; b--) stream.push((ec[i] >>> b) & 1);
    }
  }
  for (let i = 0; i < QR_REMAINDER_BITS[ver]; i++) stream.push(0);

  const size = ver * 4 + 17;
  const mod = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const reserved = Array.from({ length: size }, () => new Uint8Array(size));

  const setFn = (r, c, dark) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      mod[r][c] = dark ? 1 : 0;
      reserved[r][c] = 1;
    }
  };
  const placeFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const dark =
          dr >= 0 &&
          dr <= 6 &&
          dc >= 0 &&
          dc <= 6 &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFn(r0 + dr, c0 + dc, dark);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  const align = qrAlignmentCoords(ver);
  for (const r of align) {
    for (const c of align) {
      if (reserved[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFn(r + dr, c + dc, dark);
        }
      }
    }
  }

  for (let i = 8; i < size - 8; i++) {
    if (!reserved[6][i]) setFn(6, i, i % 2 === 0);
    if (!reserved[i][6]) setFn(i, 6, i % 2 === 0);
  }
  setFn(size - 8, 8, true);

  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      reserved[8][i] = 1;
      reserved[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i++) {
    reserved[8][size - 1 - i] = 1;
    reserved[size - 1 - i][8] = 1;
  }
  if (ver >= 7) {
    const vBits = qrVersionBits(ver);
    for (let i = 0; i < 18; i++) {
      const bit = Boolean((vBits >>> i) & 1);
      const a = Math.floor(i / 3);
      const b = (i % 3) + size - 11;
      setFn(a, b, bit);
      setFn(b, a, bit);
    }
  }

  let bitIdx = 0;
  let dir = -1;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < size; step++) {
      const row = dir === -1 ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (!reserved[row][c]) {
          mod[row][c] = bitIdx < stream.length ? stream[bitIdx++] : 0;
        }
      }
    }
    dir = -dir;
  }

  const maskFn = (m, r, c) => {
    switch (m) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    }
  };

  let bestMask = 0;
  let bestPenalty = Infinity;
  for (let m = 0; m < 8; m++) {
    const grid = mod.map((row, r) => row.map((v, c) => (reserved[r][c] ? v : v ^ (maskFn(m, r, c) ? 1 : 0))));
    let pen = 0;
    for (let r = 0; r < size; r++) {
      let run = 1;
      for (let c = 1; c < size; c++) {
        if (grid[r][c] === grid[r][c - 1]) run++;
        else {
          if (run >= 5) pen += run - 2;
          run = 1;
        }
      }
      if (run >= 5) pen += run - 2;
    }
    for (let c = 0; c < size; c++) {
      let run = 1;
      for (let r = 1; r < size; r++) {
        if (grid[r][c] === grid[r - 1][c]) run++;
        else {
          if (run >= 5) pen += run - 2;
          run = 1;
        }
      }
      if (run >= 5) pen += run - 2;
    }
    if (pen < bestPenalty) {
      bestPenalty = pen;
      bestMask = m;
    }
  }

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!reserved[r][c] && maskFn(bestMask, r, c)) {
        mod[r][c] ^= 1;
      }
    }
  }

  const fmt = qrFormatBits(bestMask);
  for (let i = 0; i < 15; i++) {
    const bit = (fmt >>> i) & 1;
    // Vertical copy per ISO/IEC 18004 Table C.1 (LSB at top-left, MSB at bottom-left).
    if (i < 6) mod[i][8] = bit;
    else if (i < 8) mod[i + 1][8] = bit;
    else mod[size - 15 + i][8] = bit;

    // Horizontal copy (LSB at top-right, MSB at top-left).
    if (i < 8) mod[8][size - 1 - i] = bit;
    else if (i === 8) mod[8][7] = bit;
    else mod[8][14 - i] = bit;
  }
  return mod;
}

function renderQrInto(container, text) {
  clearNode(container);
  const matrix = encodeQrMatrix(text);
  if (!matrix) {
    container.appendChild(
      el("div", "muted", "配对码长度超出 QR v40 容量，请使用上方「复制」按钮传递。")
    );
    return;
  }
  const size = matrix.length;
  const quiet = 4;
  const full = size + quiet * 2;
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "qr-svg");
  svg.setAttribute("viewBox", `0 0 ${full} ${full}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Pairing QR Code");

  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("width", String(full));
  bg.setAttribute("height", String(full));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);

  let d = "";
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (matrix[r][c] === 1) {
        d += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
  }
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#0f172a");
  svg.appendChild(path);
  container.appendChild(svg);
}

// --- Tabs & Event Wiring ---
function switchTab(tabName) {
  activeTab = tabName;
  for (const btn of document.querySelectorAll(".tab")) {
    const selected = btn.dataset.tab === tabName;
    btn.classList.toggle("is-active", selected);
    btn.setAttribute("aria-selected", selected ? "true" : "false");
  }
  for (const panel of document.querySelectorAll(".panel")) {
    const show = panel.id === `panel-${tabName}`;
    panel.classList.toggle("is-active", show);
    panel.hidden = !show;
  }
}

async function init() {
  for (const btn of document.querySelectorAll(".tab")) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  }

  $("btn-toggle-token").addEventListener("click", () => {
    const input = $("token-input");
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    $("btn-toggle-token").textContent = show ? "隐藏" : "显示";
  });

  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const candidate = $("token-input").value.trim();
    if (!candidate) return;
    authToken = candidate;
    try {
      await apiFetch("/api/v1/status");
      await enterConsole();
    } catch (err) {
      authToken = "";
      $("auth-error").textContent = err.message || "Token 验证失败";
      $("auth-error").hidden = false;
    }
  });

  $("btn-sign-out").addEventListener("click", () => signOut(""));
  $("btn-refresh-all").addEventListener("click", refreshAll);
  $("btn-kill").addEventListener("click", () => engageKillSwitch().catch((e) => showToast(e.message, true)));
  $("btn-resume").addEventListener("click", () => resumeNode().catch((e) => showToast(e.message, true)));

  $("btn-pair-create").addEventListener("click", () => createPairingOffer().catch((e) => showToast(e.message, true)));
  $("btn-copy-offer").addEventListener("click", () => copyText($("pair-offer-code").value, "配对码"));
  $("btn-pair-accept").addEventListener("click", () => acceptPairingCode().catch((e) => showToast(e.message, true)));
  $("btn-copy-ack").addEventListener("click", () => copyText($("pair-ack-code").value, "回执码"));
  $("btn-reload-peers").addEventListener("click", () => loadPeersAndPairings().catch((e) => showToast(e.message, true)));

  $("btn-reload-agents").addEventListener("click", () => loadAgents().catch((e) => showToast(e.message, true)));
  $("btn-save-agents").addEventListener("click", () => saveAgents().catch((e) => showToast(e.message, true)));
  $("btn-clear-agents").addEventListener("click", () => clearAgents().catch((e) => showToast(e.message, true)));
  $("btn-add-surface-root").addEventListener("click", addSurfaceRootDraft);
  $("btn-save-surfaces").addEventListener("click", () => saveSurfaces().catch((e) => showToast(e.message, true)));

  $("btn-reload-audit").addEventListener("click", () => loadAudit().catch((e) => showToast(e.message, true)));
  $("audit-filter-kind").addEventListener("change", renderAuditTable);
  $("audit-filter-text").addEventListener("input", renderAuditTable);

  await tryBootstrapFromHash();
}

init();
