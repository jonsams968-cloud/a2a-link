import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Check,
  ChevronDown,
  Copy,
  Laptop,
  Plus,
  QrCode,
  ShieldOff,
  Trash2,
  X,
} from "lucide-react";
import type { PairingRecord, TrustedPeer } from "../../types/a2a";
import { encodeQrSvgData } from "../../lib/qr";
import { formatFutureExpiry } from "../../lib/humanize";
import { Button } from "../primitives/Button";
import { LivePulseDot } from "../primitives/ThinkingLoader";

interface DevicesViewProps {
  peers: TrustedPeer[];
  pairings: PairingRecord[];
  pairModalOpen: boolean;
  onOpenPairModal: () => void;
  onClosePairModal: () => void;
  onRevokePeer: (orgId: string) => Promise<void>;
  onCreatePairing: (
    ttl: string,
    allowLoopback: boolean,
  ) => Promise<{ pairing_id: string; code: string; expires_at: string }>;
  onAcceptPairing: (
    code: string,
    allowLoopback: boolean,
  ) => Promise<{ peer_org_id: string; kind: string; imported_cards?: number; ack_code?: string }>;
  onRevokePairing: (pairingId: string) => Promise<void>;
}

export function DevicesView({
  peers,
  pairings,
  pairModalOpen,
  onOpenPairModal,
  onClosePairModal,
  onRevokePeer,
  onCreatePairing,
  onAcceptPairing,
  onRevokePairing,
}: DevicesViewProps) {
  const [expandedPeers, setExpandedPeers] = useState<Record<string, boolean>>({});
  const [modalTab, setModalTab] = useState<"create" | "accept">("create");
  const [ttl, setTtl] = useState("5m");
  const [allowLoopback, setAllowLoopback] = useState(false);
  const [offerResult, setOfferResult] = useState<{
    pairing_id: string;
    code: string;
    expires_at: string;
  } | null>(null);
  const [acceptInput, setAcceptInput] = useState("");
  const [acceptResult, setAcceptResult] = useState<{
    peer_org_id: string;
    kind: string;
    ack_code?: string;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);

  useEffect(() => {
    if (!pairModalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClosePairModal();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClosePairModal, pairModalOpen]);

  const activeQrCode =
    modalTab === "create" ? offerResult?.code : acceptResult?.ack_code;
  const qrData = useMemo(
    () => (activeQrCode ? encodeQrSvgData(activeQrCode) : null),
    [activeQrCode],
  );

  const copyWithFeedback = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      setModalError("无法访问系统剪贴板，请手动选中复制");
    }
  };

  const handleGenerate = async () => {
    setBusy(true);
    setModalError(null);
    try {
      const res = await onCreatePairing(ttl, allowLoopback);
      setOfferResult(res);
    } catch (err) {
      setModalError(err instanceof Error ? err.message : "生成配对码失败");
    } finally {
      setBusy(false);
    }
  };

  const handleAccept = async () => {
    const trimmed = acceptInput.trim();
    if (!trimmed) {
      setModalError("请先粘贴对端配对码或 Ack 回执码");
      return;
    }
    setBusy(true);
    setModalError(null);
    try {
      const res = await onAcceptPairing(trimmed, allowLoopback);
      setAcceptResult(res);
      setAcceptInput("");
    } catch (err) {
      setModalError(err instanceof Error ? err.message : "导入配对码失败");
    } finally {
      setBusy(false);
    }
  };

  const pendingPairings = pairings.filter((p) => p.status === "pending" && !p.expired);

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      {/* Header row with single primary action */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[15px] font-semibold tracking-tight text-ink">
            已配对设备与信任列表
          </h1>
          <p className="text-[12.5px] text-ink-2">
            仅已建立签名互信的设备可通过 Relay 发现并调用本机受控能力。
          </p>
        </div>

        <Button variant="accent" size="sm" onClick={onOpenPairModal}>
          <Plus className="size-3.5" />
          <span>配对新设备</span>
        </Button>
      </div>

      {/* Paired Devices Cards */}
      {peers.length === 0 ? (
        <div className="rounded-card bg-surface p-8 text-center shadow-card">
          <div className="mx-auto flex size-10 items-center justify-center rounded-full bg-inset text-ink-3">
            <Laptop className="size-5" />
          </div>
          <h2 className="mt-3 text-[14px] font-semibold text-ink">
            尚未配对任何设备
          </h2>
          <p className="mt-1 text-[12.5px] text-ink-2">
            点击右上角「+ 配对新设备」生成一次性二维码，30 秒内完成双端建信。
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {peers.map((peer) => {
            const expanded = Boolean(expandedPeers[peer.org_id]);
            const capabilityBadges: string[] = [];
            if (peer.surface_descriptor) capabilityBadges.push("只读目录");
            if (peer.agent_surface?.selected_agents?.length) {
              capabilityBadges.push(`Agent (${peer.agent_surface.selected_agents.length})`);
            }
            if (peer.compute_surface?.jobs?.length) {
              capabilityBadges.push(`算力 (${peer.compute_surface.jobs.length})`);
            }
            if (capabilityBadges.length === 0) {
              capabilityBadges.push(`能力卡 ${peer.cards_count ?? 0}`);
            }

            return (
              <article
                key={peer.org_id}
                className="rounded-card bg-surface p-4 shadow-card transition-shadow"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-control bg-inset text-ink-2 shadow-hairline">
                      <Laptop className="size-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {peer.online === undefined ? (
                          <span
                            title="已签名信任设备"
                            className="size-2 shrink-0 rounded-full bg-accent"
                          />
                        ) : (
                          <LivePulseDot tone={peer.online ? "ok" : "muted"} />
                        )}
                        <h3 className="truncate text-[14px] font-semibold text-ink">
                          {peer.principal_id || peer.org_id}
                        </h3>
                        <span className="rounded-chip bg-inset px-1.5 py-0.5 text-[11px] text-ink-3">
                          {peer.harness_id || "a2a-node"}
                        </span>
                        {peer.online === undefined && (
                          <span className="rounded-chip bg-green-tint px-1.5 py-0.5 text-[10.5px] font-medium text-green">
                            已信任
                          </span>
                        )}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        {capabilityBadges.map((tag) => (
                          <span
                            key={tag}
                            className="rounded-chip bg-accent-tint px-2 py-0.5 text-[11px] font-medium text-accent-ink"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedPeers((prev) => ({
                          ...prev,
                          [peer.org_id]: !expanded,
                        }))
                      }
                      aria-expanded={expanded}
                      className="inline-flex items-center gap-1 rounded-control px-2 py-1 text-[12px] text-ink-3 hover:bg-hover hover:text-ink-2"
                    >
                      <span>技术详情</span>
                      <ChevronDown
                        className={`size-3.5 transition-transform duration-200 ${
                          expanded ? "rotate-180" : ""
                        }`}
                      />
                    </button>
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => void onRevokePeer(peer.org_id)}
                      className="text-red hover:bg-red-tint hover:text-red"
                    >
                      <ShieldOff className="size-3" />
                      <span>撤销</span>
                    </Button>
                  </div>
                </div>

                {/* Collapsible Cryptographic / Network Details */}
                {expanded && (
                  <div className="mt-3 rounded-control bg-inset p-3 shadow-hairline grid grid-cols-1 gap-1.5 text-[11.5px] font-mono text-ink-2 sm:grid-cols-2">
                    <div className="truncate">
                      <span className="text-ink-3">org_id: </span>
                      <span data-selectable="true">{peer.org_id}</span>
                    </div>
                    <div className="truncate">
                      <span className="text-ink-3">instance / key: </span>
                      <span data-selectable="true">
                        {peer.instance_id || peer.network_id || "-"} / {peer.org_key_id || "-"}
                      </span>
                    </div>
                    <div className="truncate sm:col-span-2">
                      <span className="text-ink-3">key_fingerprint: </span>
                      <span data-selectable="true">{peer.key_fingerprint || "-"}</span>
                    </div>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}

      {/* Pending Pairings (if any) */}
      {pendingPairings.length > 0 && (
        <section className="rounded-card bg-surface p-4 shadow-card space-y-2.5">
          <h2 className="text-[13px] font-semibold text-ink">
            待确认配对码（{pendingPairings.length}）
          </h2>
          <div className="space-y-2">
            {pendingPairings.map((item) => (
              <div
                key={item.pairing_id}
                className="flex items-center justify-between gap-3 rounded-control bg-inset px-3 py-2 text-[12px]"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <QrCode className="size-3.5 shrink-0 text-accent-ink" />
                  <span className="font-mono text-ink truncate">{item.pairing_id}</span>
                  <span className="rounded-chip bg-orange-tint px-1.5 py-0.5 text-[11px] text-orange">
                    {item.kind}
                  </span>
                  <span className="text-ink-3 tabular-nums">
                    {formatFutureExpiry(item.expires_at)}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void onRevokePairing(item.pairing_id)}
                  className="inline-flex items-center gap-1 rounded-control px-2 py-1 text-ink-3 hover:bg-hover hover:text-red"
                >
                  <Trash2 className="size-3" />
                  <span>作废</span>
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Centered Pairing Modal */}
      <AnimatePresence>
        {pairModalOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
            onClick={onClosePairModal}
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 8 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
              onClick={(e) => e.stopPropagation()}
              role="dialog"
              aria-modal="true"
              aria-label="配对新设备"
              className="w-full max-w-md overflow-hidden rounded-window bg-surface shadow-overlay"
            >
              {/* Modal header */}
              <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
                <h2 className="text-[14.5px] font-semibold text-ink">
                  配对新设备
                </h2>
                <button
                  type="button"
                  onClick={onClosePairModal}
                  aria-label="关闭"
                  className="flex size-7 items-center justify-center rounded-control text-ink-3 hover:bg-hover hover:text-ink"
                >
                  <X className="size-4" />
                </button>
              </div>

              {/* Segmented tab */}
              <div className="px-5 pt-3.5">
                <div className="grid grid-cols-2 gap-1 rounded-control bg-inset p-1 shadow-hairline">
                  <button
                    type="button"
                    onClick={() => {
                      setModalTab("create");
                      setModalError(null);
                    }}
                    className={`h-7 rounded-[6px] text-[12.5px] font-medium transition-colors ${
                      modalTab === "create"
                        ? "bg-surface text-ink shadow-btn"
                        : "text-ink-2 hover:text-ink"
                    }`}
                  >
                    生成本机配对码
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setModalTab("accept");
                      setModalError(null);
                    }}
                    className={`h-7 rounded-[6px] text-[12.5px] font-medium transition-colors ${
                      modalTab === "accept"
                        ? "bg-surface text-ink shadow-btn"
                        : "text-ink-2 hover:text-ink"
                    }`}
                  >
                    输入对端配对码
                  </button>
                </div>
              </div>

              <div className="p-5 space-y-4">
                {modalTab === "create" ? (
                  <>
                    <div className="flex items-center justify-between gap-3">
                      <span className="text-[12.5px] text-ink-2">有效期胶囊</span>
                      <div className="flex items-center gap-1">
                        {["5m", "15m", "1h", "24h"].map((opt) => (
                          <button
                            key={opt}
                            type="button"
                            onClick={() => setTtl(opt)}
                            className={`rounded-full px-2.5 py-1 text-[11.5px] font-medium transition-colors ${
                              ttl === opt
                                ? "bg-accent-tint text-accent-ink"
                                : "bg-inset text-ink-3 hover:text-ink"
                            }`}
                          >
                            {opt}
                          </button>
                        ))}
                      </div>
                    </div>

                    <Button
                      variant="primary"
                      size="md"
                      className="w-full"
                      disabled={busy}
                      onClick={() => void handleGenerate()}
                    >
                      <QrCode className="size-4" />
                      <span>{offerResult ? "重新生成一次性配对码" : "生成一次性配对码"}</span>
                    </Button>

                    {offerResult && (
                      <div className="space-y-3 rounded-card bg-inset p-4 shadow-hairline">
                        <div className="flex items-center justify-between text-[11.5px]">
                          <span className="rounded-full bg-orange-tint px-2 py-0.5 font-medium text-orange tabular-nums">
                            有效至 {new Date(offerResult.expires_at).toLocaleTimeString("zh-CN")}
                          </span>
                          <Button
                            variant="secondary"
                            size="xs"
                            onClick={() => void copyWithFeedback(offerResult.code, "offer")}
                          >
                            {copiedKey === "offer" ? (
                              <>
                                <Check className="size-3 text-green" />
                                <span>已复制</span>
                              </>
                            ) : (
                              <>
                                <Copy className="size-3" />
                                <span>一键复制配对码</span>
                              </>
                            )}
                          </Button>
                        </div>

                        {qrData && (
                          <div className="mx-auto w-fit rounded-card bg-white p-3 shadow-hairline">
                            <svg
                              viewBox={qrData.viewBox}
                              className="size-44"
                              role="img"
                              aria-label="设备配对二维码"
                            >
                              <rect width={qrData.size} height={qrData.size} fill="#ffffff" />
                              <path d={qrData.path} fill="#09090b" />
                            </svg>
                          </div>
                        )}

                        <textarea
                          readOnly
                          rows={2}
                          value={offerResult.code}
                          className="w-full resize-none rounded-control bg-page p-2 font-mono text-[11px] text-ink-2 shadow-hairline"
                        />
                      </div>
                    )}
                  </>
                ) : (
                  <>
                    <div className="space-y-1.5">
                      <label className="block text-[12.5px] font-medium text-ink-2">
                        粘贴对端的 <code className="font-mono">a2a-pair-v1...</code> 或 Ack 回执码
                      </label>
                      <textarea
                        rows={3}
                        spellCheck={false}
                        value={acceptInput}
                        onChange={(e) => setAcceptInput(e.target.value)}
                        placeholder="粘贴一次性配对码..."
                        className="w-full rounded-control bg-field p-2.5 font-mono text-[12px] text-ink shadow-hairline placeholder:text-ink-3"
                      />
                    </div>

                    <Button
                      variant="primary"
                      size="md"
                      className="w-full"
                      disabled={busy}
                      onClick={() => void handleAccept()}
                    >
                      <span>导入并建立签名互信</span>
                    </Button>

                    {acceptResult && (
                      <div className="space-y-2.5 rounded-card bg-green-tint p-3.5 text-[12.5px]">
                        <div className="font-medium text-green">
                          已信任 {acceptResult.peer_org_id}
                        </div>
                        {acceptResult.ack_code && (
                          <div className="space-y-2">
                            <div className="flex items-center justify-between">
                              <span className="text-[11.5px] text-ink-2">
                                请将回执码返回给发起方完成双向确认
                              </span>
                              <Button
                                variant="secondary"
                                size="xs"
                                onClick={() =>
                                  void copyWithFeedback(acceptResult.ack_code!, "ack")
                                }
                              >
                                <Copy className="size-3" />
                                <span>{copiedKey === "ack" ? "已复制" : "复制回执"}</span>
                              </Button>
                            </div>
                            {qrData && (
                              <div className="mx-auto w-fit rounded-card bg-white p-2.5 shadow-hairline">
                                <svg viewBox={qrData.viewBox} className="size-36">
                                  <rect width={qrData.size} height={qrData.size} fill="#ffffff" />
                                  <path d={qrData.path} fill="#09090b" />
                                </svg>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </>
                )}

                <label className="flex items-center gap-2 text-[11.5px] text-ink-3">
                  <input
                    type="checkbox"
                    checked={allowLoopback}
                    onChange={(e) => setAllowLoopback(e.target.checked)}
                    className="rounded border-line-strong accent-accent"
                  />
                  <span>本地开发测试：允许回环地址（allow_insecure_loopback）</span>
                </label>

                {modalError && (
                  <div className="rounded-control bg-red-tint px-3 py-2 text-[12px] text-red">
                    {modalError}
                  </div>
                )}
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
