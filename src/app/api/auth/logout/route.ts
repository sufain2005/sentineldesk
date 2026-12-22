import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";
import { getSessionFromRequest } from "@/lib/auth/permissions";
import { revokeSession, SESSION_COOKIE_NAME } from "@/lib/auth/session";

export async function POST(req: NextRequest) {
  try {
    const session = await getSessionFromRequest(req);
    if (session?.sessionId) {
      await revokeSession(session.sessionId, session.userId);
    }

    const res = NextResponse.json({
      success: true,
      message: "Session terminated and revoked.",
    });

    // Clear secure session cookie
    res.cookies.set(SESSION_COOKIE_NAME, "", {
      path: "/",
      maxAge: 0,
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    });

    return res;
  } catch (error) {
    console.error("Logout error:", error);
    return NextResponse.json({ error: "Internal Server Error" }, { status: 500 });
  }
}
