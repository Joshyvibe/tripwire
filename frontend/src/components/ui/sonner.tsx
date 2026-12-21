"use client";
import { Toaster as Sonner, type ToasterProps } from "sonner";

/** Toast notifications (shadcn/ui wraps sonner). Dark theme, bottom-right. */
function Toaster(props: ToasterProps) {
  return <Sonner theme="dark" position="bottom-right" className="toaster group"
    style={{ "--normal-bg": "var(--popover)", "--normal-text": "var(--popover-foreground)",
      "--normal-border": "var(--border)" } as React.CSSProperties} {...props} />;
}

export { Toaster };
