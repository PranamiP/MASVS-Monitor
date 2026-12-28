import { NextResponse } from "next/server";

// Optional site password. Set SITE_PASSWORD (in Vercel: Settings → Environment Variables)
// and the browser asks for it; any user name works. The Python functions check it too
// (api/_masvs/web.py), because on Vercel they do not pass through this middleware.
export function middleware(req) {
  const password = process.env.SITE_PASSWORD;
  if (!password) return NextResponse.next();
  const header = req.headers.get("authorization") || "";
  if (header.startsWith("Basic ")) {
    let given = "";
    try {
      const text = new TextDecoder().decode(Uint8Array.from(atob(header.slice(6)), (c) => c.charCodeAt(0)));
      given = text.slice(text.indexOf(":") + 1);
    } catch {}
    if (same(given, password)) return NextResponse.next();
  }
  return new NextResponse("Password required.", {
    status: 401,
    headers: { "WWW-Authenticate": 'Basic realm="MASVS dashboard"', "Cache-Control": "no-store" },
  });
}

// Compares every character, so the time taken does not hint at how much was right.
function same(a, b) {
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}

export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
