import { NextRequest, NextResponse } from "next/server";

const COOKIE_NAME = "cg_session";
const BACKEND_BASE = (
  process.env.BACKEND_URL ||
  process.env.NEXT_PUBLIC_API_URL ||
  "http://localhost:8000"
).replace(/\/+$/, "");

function cookieOptions(maxAge?: number) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax" as const,
    path: "/",
    ...(typeof maxAge === "number" ? { maxAge } : {}),
  };
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ action: string }> }
) {
  const { action } = await context.params;
  if (action !== "session") {
    return NextResponse.json({ detail: "Not found" }, { status: 404 });
  }

  const token = request.cookies.get(COOKIE_NAME)?.value;
  if (!token) {
    return NextResponse.json({ authenticated: false, user: null, access_token: null });
  }

  try {
    const res = await fetch(`${BACKEND_BASE}/api/auth/me`, {
      method: "GET",
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });
    if (res.status === 401) {
      const out = NextResponse.json({ authenticated: false, user: null, access_token: null });
      out.cookies.set(COOKIE_NAME, "", cookieOptions(0));
      return out;
    }
    if (!res.ok) {
      return NextResponse.json(
        { authenticated: false, user: null, access_token: null, detail: "Unable to verify session" },
        { status: res.status }
      );
    }
    const user = await res.json();
    return NextResponse.json({ authenticated: true, user, access_token: token });
  } catch {
    return NextResponse.json(
      { authenticated: false, user: null, access_token: null, detail: "Authentication service unreachable" },
      { status: 502 }
    );
  }
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ action: string }> }
) {
  const { action } = await context.params;

  if (action === "logout") {
    const token = request.cookies.get(COOKIE_NAME)?.value;
    if (token) {
      try {
        await fetch(`${BACKEND_BASE}/api/auth/logout`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
          cache: "no-store",
        });
      } catch {
        // Always clear the first-party session cookie even if backend is waking up
      }
    }
    const out = NextResponse.json({ logged_out: true });
    out.cookies.set(COOKIE_NAME, "", cookieOptions(0));
    return out;
  }

  if (action !== "login" && action !== "register") {
    return NextResponse.json({ detail: "Not found" }, { status: 404 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ detail: "Invalid JSON payload" }, { status: 400 });
  }

  try {
    const res = await fetch(`${BACKEND_BASE}/api/auth/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
    });
    const data = await res.json().catch(() => ({ detail: `Request failed (${res.status})` }));
    if (!res.ok) {
      return NextResponse.json(data, { status: res.status });
    }
    const out = NextResponse.json(
      { user: data.user, access_token: data.access_token },
      { status: res.status }
    );
    out.cookies.set(COOKIE_NAME, data.access_token, cookieOptions(Number(data.expires_in) || 43200));
    return out;
  } catch {
    return NextResponse.json(
      { detail: "Unable to reach the CodeGuardian authentication service. Please try again." },
      { status: 502 }
    );
  }
}
