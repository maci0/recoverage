import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps, Ref } from "preact";

import { cn } from "@/lib/cn";

/** The one control recipe, after shadcn/ui's Button, read through the relumea
 * tokens.
 *
 * `secondary` is the bordered default; `primary` is the filled action (at most
 * one per view); `ghost` is a toolbar control with no edge until hovered.
 * `active` marks the pressed control in a group and is carried on the element
 * as `data-active`, which the forced-colors rule and the browser specs query. */
export const controlVariants = cva(
  [
    "inline-flex shrink-0 cursor-pointer select-none items-center justify-center gap-1.5",
    "whitespace-nowrap border font-medium",
    "transition-colors",
    "disabled:cursor-not-allowed disabled:opacity-50",
    "aria-disabled:cursor-progress",
  ],
  {
    variants: {
      variant: {
        secondary:
          "border-control-line bg-surface text-text hover:border-control-line-hover hover:bg-surface-2",
        primary: "border-transparent bg-text text-surface hover:bg-ink-hover",
        ghost: "border-transparent bg-transparent text-text-muted hover:bg-surface-2 hover:text-text",
        active: "border-control-line-hover bg-surface-3 text-text",
        // On lamp glass, where only the `panel-*` tokens are set: one look in
        // both themes, because the glass has one.
        glass: "border-panel-muted bg-panel text-panel-muted hover:bg-panel-line hover:text-panel-ink",
        "glass-active": "border-panel-ink bg-panel-line text-panel-ink",
      },
      // `rounded` and `font` are axes, not utilities a `className` override
      // appends beside the recipe's own: `cn` no longer merges conflicting
      // utilities (see `lib/cn.ts`), so a tab that wants `rounded-chip`
      // picks it here rather than carrying `rounded-control rounded-chip`
      // and letting the stylesheet order arbitrate. `control` and the
      // sans face stay the defaults, so every existing caller reads the
      // same recipe it did.
      rounded: {
        control: "rounded-control",
        chip: "rounded-chip",
      },
      font: {
        sans: "font-sans",
        mono: "font-mono",
      },
      size: {
        // sm and icon carry a 24px minimum (min-h-6/min-w-6): the WCAG 2.5.8
        // AA floor, with room to grow when a label wraps or a line height
        // exceeds the box. A fixed h-6/size-6 clipped a wrapped label and a
        // two-line accessible name (SC 2.5.8 / 1.4.10).
        sm: "min-h-6 px-2 py-0.5 text-micro",
        md: "min-h-8 px-3 py-1 text-data",
        icon: "min-h-6 min-w-6 p-1 text-data",
      },
    },
    defaultVariants: { variant: "secondary", rounded: "control", font: "sans", size: "md" },
  },
);

export type ButtonProps = ComponentProps<"button"> &
  Omit<VariantProps<typeof controlVariants>, "variant"> & {
    variant?: "secondary" | "primary" | "ghost" | "glass";
    /** Rendered as the pressed control of its group. */
    active?: boolean;
    /** The ref reaches the `<button>` itself: preact/jsx-runtime leaves
     * `ref` in a function component's props (it extracts it only for host
     * elements), so naming it here forwards it natively — no
     * `preact/compat` `forwardRef` shim on the critical path. */
    ref?: Ref<HTMLButtonElement>;
  };

export function Button({
  className,
  active,
  variant,
  rounded,
  font,
  size,
  ref,
  ...props
}: ButtonProps) {
  const pressed = variant === "glass" ? "glass-active" : "active";
  return (
    <button
      ref={ref ?? null}
      type="button"
      data-active={active === true ? "" : undefined}
      className={cn(
        controlVariants({ variant: active === true ? pressed : variant, rounded, font, size }),
        className,
      )}
      {...props}
    />
  );
}
