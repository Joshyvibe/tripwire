import type { NextConfig } from "next";

// In development the browser talks to `next dev` for pages and /api (forwarded to
// Django below), so the session cookie and CSRF token work as one site, no CORS.
// In the containers nginx sends /api and /ws to Django itself and the rewrite is
// never used. `standalone` produces a small self-contained server for the image.
// Tailwind runs as a Turbopack loader (the Next.js 16 recommended setup).
const API_URL = process.env.TRIPWIRE_API_URL ?? "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  output: "standalone",
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: { rules: { "*.css": { loaders: ["@tailwindcss/turbopack"] } } },
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API_URL}/api/:path*` }];
  },
};

export default nextConfig;
