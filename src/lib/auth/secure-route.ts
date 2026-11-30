import { NextRequest, NextResponse } from "next/server";
import { requireSession } from "./permissions";
import { verifyCsrfProtection } from "./csrf";
export function secureRoute<T>(handler: (req: NextRequest, context: T) => Promise<Response>) {
  return async (req: NextRequest, context?: T): Promise<Response> => {
    try {
      const session = await requireSession(req);
      const url = new URL(req.url);
      const mutating = !["GET", "HEAD"].includes(req.method);
      if (mutating && !verifyCsrfProtection(req).valid) return NextResponse.json({error:"CSRF validation failed"}, {status:403});
      let body: Record<string, unknown> | undefined;
      if (mutating) {
        body = await req.json();
        if (!body || typeof body !== "object" || Array.isArray(body)) return NextResponse.json({error:"Invalid body"}, {status:400});
      }
      for (const key of ["orgId", "requestedOrgId"]) {
        const requested = body?.[key] ?? url.searchParams.get(key);
        if (requested && requested !== session.organisationId) return NextResponse.json({error:"Tenant access denied"}, {status:403});
      }
      if (url.pathname.endsWith("/alerts/simulate") && session.role !== "ADMIN") return NextResponse.json({error:"Admin required"}, {status:403});
      url.searchParams.set("userId", session.userId);
      url.searchParams.set("orgId", session.organisationId);
      if (body) { body.userId = session.userId; body.orgId = session.organisationId; }
      const headers = new Headers(req.headers);
      headers.delete("content-length");
      const trusted = new NextRequest(url, {method:req.method, headers, ...(body ? {body:JSON.stringify(body)} : {})});
      return await handler(trusted, context as T);
    } catch (error) {
      const name = (error as Error).name;
      const status = name === "UnauthorizedError" ? 401 : ["ForbiddenError", "TenantAccessDeniedError"].includes(name) ? 403 : error instanceof SyntaxError ? 400 : 503;
      return NextResponse.json({error: status === 503 ? "Service unavailable" : status === 401 ? "Authentication required" : "Request denied"}, {status});
    }
  };
}
