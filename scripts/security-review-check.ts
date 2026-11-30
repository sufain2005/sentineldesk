/** Isolated review probes: forces offline mode; never connects to a database. */
async function main() {
  delete process.env.DATABASE_URL;
  const { NextRequest } = await import("next/server");
  const request = (path: string, body?: unknown, cookie?: string) => new NextRequest(`http://localhost${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      "content-type": "application/json",
      "x-sentinel-csrf": "1",
      ...(cookie ? { cookie: `sentinel_session=${cookie}` } : {}),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const { GET: events } = await import("../src/app/api/events/route");
  for (const path of ["/api/events", "/api/events?orgId=org_cybershield&userId=usr_analyst_taylor"]) {
    const response = await events(request(path));
    const body = await response.json();
    console.log("UNAUTHENTICATED_EVENTS", { path, status: response.status, count: body.count });
  }
  const { POST: role } = await import("../src/app/api/tenant/users/role/route");
  const roleResponse = await role(request("/api/tenant/users/role", { targetUserId: "usr_analyst_alex", newRole: "ADMIN" }));
  console.log("UNAUTHENTICATED_ROLE_CHANGE", { status: roleResponse.status, success: (await roleResponse.json()).success });
  const { POST: recover } = await import("../src/app/api/auth/recover/route");
  const recovery = await recover(request("/api/auth/recover", { email: "alex.chen@sentineldesk.internal" }));
  console.log("RESET_TOKEN_DISCLOSURE", { status: recovery.status, returnedToken: Boolean((await recovery.json()).recoveryTokenPreview) });
  const { POST: login } = await import("../src/app/api/auth/login/route");
  const loginResponse = await login(request("/api/auth/login", { email: "morgan.admin@sentineldesk.internal", password: "SentinelAdmin2026!" }));
  const challenge = await loginResponse.json();
  const { GET: me } = await import("../src/app/api/auth/me/route");
  const meResponse = await me(request("/api/auth/me", undefined, challenge.tempToken));
  const meBody = await meResponse.json();
  console.log("MFA_PENDING_TOKEN_AS_SESSION", { mfaRequired: challenge.mfaRequired, authenticated: meBody.authenticated, role: meBody.session?.role });
  const { verifyTotpCode } = await import("../src/lib/auth/mfa");
  console.log("FIXED_MFA_CODE", { accepted: verifyTotpCode("DIFFERENTSECRET234", "749201") });
  try { verifyTotpCode("DIFFERENTSECRET234", "1"); }
  catch { console.log("MALFORMED_MFA_CODE", { throws: true }); }
  const { createSessionToken } = await import("../src/lib/auth/session");
  const adminToken = await createSessionToken({ userId: "usr_admin_morgan", email: "morgan.admin@sentineldesk.internal", name: "Morgan Vance", organisationId: "org_acme_corp", organisationName: "Acme", organisationSlug: "acme-corp", role: "ADMIN", sessionId: "isolated-review", isMfaVerified: true, sudoUntil: Math.floor(Date.now() / 1000) + 60 });
  const { POST: provision } = await import("../src/app/api/sources/provision/route");
  const provisionResponse = await provision(request("/api/sources/provision", { name: "review-probe", type: "AUTH" }, adminToken));
  const provisionBody = await provisionResponse.json();
  const { verifyIngestionToken } = await import("../src/lib/ingestion/credentials");
  console.log("OFFLINE_PROVISION", { status: provisionResponse.status, returnedTokenWorks: Boolean(await verifyIngestionToken(provisionBody.rawToken)) });
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
