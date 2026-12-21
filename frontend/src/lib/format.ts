// Small display helpers. Pure (the caller passes "now"), so they are easy to test
// and safe to call while rendering.

export function timeAgo(iso: string, now: number): string {
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  if (s < 45) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  return `${Math.round(h / 24)} d ago`;
}

/** "14:02" until an approval expires, or "expired". */
export function countdown(ms: number): string {
  if (ms <= 0) return "expired";
  const t = Math.floor(ms / 1000);
  return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, "0")}`;
}

/** "revoke_sessions" → "Revoke sessions". */
export function humanize(s: string): string {
  const t = s.replaceAll("_", " ").replace(/\b(ip|api|mfa)\b/gi, (w) => w.toUpperCase());
  return t.charAt(0).toUpperCase() + t.slice(1);
}

export function money(v: string | number | null | undefined): string {
  return v == null || v === "" ? "–" : `$${Number(v).toFixed(4)}`;
}

export function dateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
