import type { ReactNode } from "react";

const CHEVRON_DELAYS = Array.from({ length: 9 }, (_, i) => {
  const r = Math.floor(i / 3);
  const c = i % 3;
  return (c + Math.abs(r - 1)) * 90;
});

const ORBIT_ORDER = [0, 1, 2, 5, 8, 7, 6, 3];
const ORBIT_DELAYS = Array.from({ length: 9 }, (_, i) => {
  const k = ORBIT_ORDER.indexOf(i);
  return k === -1 ? null : k * 110;
});

export type LoaderVariant = "drive" | "dots" | "orbit";

export function PixelLoader({
  variant = "orbit",
  toneClass = "bg-ink",
}: {
  variant?: LoaderVariant;
  toneClass?: string;
}) {
  const delays = variant === "orbit" ? ORBIT_DELAYS : CHEVRON_DELAYS;
  const dur = variant === "orbit" ? 950 : 650;
  const round = variant === "dots";

  return (
    <span
      aria-hidden
      className="grid shrink-0 grid-cols-[repeat(3,4px)] gap-[1.5px]"
    >
      {delays.map((delay, idx) => (
        <span
          key={idx}
          className={`size-[4px] ${toneClass} ${round ? "rounded-full" : "rounded-[1px]"}`}
          style={{
            opacity: delay === null ? 0.08 : 0.18,
            animation:
              delay === null
                ? "none"
                : `pixel-on ${dur}ms ease-in-out ${delay}ms infinite`,
          }}
        />
      ))}
    </span>
  );
}

export function ShimmerText({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <span
      className={`inline-block bg-clip-text text-transparent ${className}`}
      style={{
        backgroundImage:
          "linear-gradient(90deg, var(--ink-3) 35%, var(--ink) 50%, var(--ink-3) 65%)",
        backgroundSize: "200% 100%",
        animation: "shimmer-text 1.6s linear infinite",
      }}
    >
      {children}
    </span>
  );
}

export function LivePulseDot({
  tone = "ok",
}: {
  tone?: "ok" | "warn" | "danger" | "muted";
}) {
  const color =
    tone === "ok"
      ? "bg-green"
      : tone === "warn"
        ? "bg-orange"
        : tone === "danger"
          ? "bg-red"
          : "bg-ink-3";

  return (
    <span className="relative inline-flex size-2 shrink-0 items-center justify-center">
      {tone !== "muted" && (
        <span
          aria-hidden
          className={`absolute inset-0 rounded-full ${color}`}
          style={{ animation: "pulse-ring 2.2s cubic-bezier(0.22, 1, 0.36, 1) infinite" }}
        />
      )}
      <span className={`relative size-2 rounded-full ${color}`} />
    </span>
  );
}
