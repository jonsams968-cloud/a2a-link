import type { ButtonHTMLAttributes } from "react";
import { clsx } from "clsx";

export type ButtonVariant =
  | "primary"
  | "secondary"
  | "ghost"
  | "accent"
  | "success"
  | "danger"
  | "quiet";

export type ButtonSize = "xs" | "sm" | "md";

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    "bg-ink text-page hover:opacity-90 shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]",
  secondary: "bg-surface text-ink shadow-btn hover:bg-hover",
  ghost: "bg-hover-2 text-ink hover:bg-line-strong",
  accent:
    "bg-accent text-white hover:bg-accent-ink shadow-[inset_0_1px_0_rgba(255,255,255,0.18)]",
  success:
    "bg-green text-white hover:brightness-95 shadow-[inset_0_1px_0_rgba(255,255,255,0.18)]",
  danger:
    "bg-red text-white hover:brightness-95 shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]",
  quiet: "text-ink-2 hover:bg-hover hover:text-ink",
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  xs: "h-7 rounded-full px-2.5 text-[12px] font-medium leading-none gap-1.5",
  sm: "h-[30px] rounded-full px-3.5 text-[12.5px] font-medium leading-none gap-1.5",
  md: "h-9 rounded-full px-4 text-[13px] font-medium leading-none gap-2",
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
}

export function Button({
  variant = "secondary",
  size = "sm",
  className,
  type = "button",
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={clsx(
        "inline-flex items-center justify-center select-none whitespace-nowrap",
        "transition-[transform,translate,scale,background-color,opacity,filter] duration-150 ease-out",
        "active:scale-[0.96] disabled:pointer-events-none disabled:opacity-45",
        VARIANT_CLASSES[variant],
        SIZE_CLASSES[size],
        className,
      )}
      {...props}
    />
  );
}
