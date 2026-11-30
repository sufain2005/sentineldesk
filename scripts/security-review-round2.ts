/** Local review probes. Database access is disabled for the entire process. */
async function review() {
  delete process.env.DATABASE_URL;
  Object.assign(process.env, { NODE_ENV: "production" });
  const { NextRequest } = await import("next/server");
  const req = (path: string, body?: unknown, method?: string, cookie?: string, extraHeaders = {}) => new NextRequest(`http://localhost${path}`, {
    method: method || (body === undefined ? "GET" : "POST"),
    headers: { "content-type": "application/json", "x-sentinel-csrf": "1", ...(cookie ? { cookie: `sentinel_session=${cookie}` } : {}), ...extraHeaders },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const results: Record<string, unknown> = {};
  const { GET: alerts } = await import("../src/app/api/alerts/route");
  const alertResponse = await alerts(req("/api/alerts"));
  const alertBody = await alertResponse.json();
  results.anonymousAlerts = { status: alertResponse.status, count: alertBody.count };
  const crossTenantAlerts = await alerts(req("/api/alerts?orgId=org_cybershield&userId=usr_analyst_taylor"));
  results.anonymousOtherTenant = { status: crossTenantAlerts.status, count: (await crossTenantAlerts.json()).count };
  const { GET: dashboard } = await import("../src/app/api/dashboard/route");
  const { GET: audit } = await import("../src/app/api/audit/route");
  const { GET: sources } = await import("../src/app/api/sources/route");
  const { GET: config, POST: updateConfig } = await import("../src/app/api/notifications/config/route");
  results.anonymousReads = {
    dashboard: (await dashboard(req("/api/dashboard"))).status,
    audit: (await audit(req("/api/audit"))).status,
    sources: (await sources(req("/api/sources?orgId=org_cybershield"))).status,
    notificationConfig: (await config(req("/api/notifications/config"))).status,
  };
  results.anonymousNotificationDisable = (await updateConfig(req("/api/notifications/config", { updates: { enabled: false } }))).status;
  const { PATCH: updateAlert } = await import("../src/app/api/alerts/[id]/route");
  if (alertBody.alerts?.[0]) {
    results.anonymousPriorityChange = (await updateAlert(req("/api/alerts/probe", { action: "priority", newSeverity: "LOW" }, "PATCH"), { params: { id: alertBody.alerts[0].id } })).status;
  }
  const { POST: ingest } = await import("../src/app/api/events/route");
  const largePayload = { eventId: "round2-oversize", eventType: "review.test", account: "review", sourceIp: "192.0.2.1", metadata: { text: "a".repeat(70000) } };
  results.oversizeWithoutContentLength = {
    bytes: Buffer.byteLength(JSON.stringify(largePayload)),
    status: (await ingest(req("/api/events", largePayload, "POST", undefined, { authorization: "Bearer snt_ingest_auth_acme_demo_secret_token_2026" }))).status,
  };
  const { POST: login } = await import("../src/app/api/auth/login/route");
  const { POST: mfa } = await import("../src/app/api/auth/mfa/verify/route");
  const { generateTotpCode } = await import("../src/lib/auth/mfa");
  const challengeResponse = await login(req("/api/auth/login", { email: "morgan.admin@sentineldesk.internal", password: "SentinelAdmin2026!" }));
  const challenge = await challengeResponse.json();
  const mfaBody = { tempToken: challenge.tempToken, code: generateTotpCode("JBSWY3DPEHPK3PXP") };
  const firstMfa = await mfa(req("/api/auth/mfa/verify", mfaBody));
  const replayMfa = await mfa(req("/api/auth/mfa/verify", mfaBody));
  const fullSession = firstMfa.cookies.get("sentinel_session")?.value;
  results.productionDemoAdmin = { login: challengeResponse.status, mfa: firstMfa.status, challengeReplay: replayMfa.status };
  const { POST: rotate } = await import("../src/app/api/sources/rotate/route");
  const rotated = await rotate(req("/api/sources/rotate", { sourceId: "src_acme_auth", sourceName: "auth-service" }, "POST", fullSession));
  const rotatedBody = await rotated.json();
  const { verifyIngestionToken } = await import("../src/lib/ingestion/credentials");
  results.offlineRotation = { status: rotated.status, newKeyWorks: Boolean(await verifyIngestionToken(rotatedBody.rawToken)), oldKeyStillWorks: Boolean(await verifyIngestionToken("snt_ingest_auth_acme_demo_secret_token_2026")) };
  const { recordAuditEvent, verifyAuditChain } = await import("../src/lib/audit/tamper-evident");
  const { memoryStore } = await import("../src/lib/detection/memory-store");
  memoryStore.wipeTenantData("review_audit");
  const record = await recordAuditEvent({ organisationId: "review_audit", userId: "actor-a", action: "AUDIT_LOGS_EXPORTED", targetType: "EXPORT", targetId: "probe" });
  results.auditChangedIdentityAccepted = verifyAuditChain([{ ...record, userId: "actor-b", ipAddress: "203.0.113.9" }]).isValid;
  results.auditMissingSealAccepted = verifyAuditChain([{ ...record, targetId: "altered", recordHash: null }]).isValid;
  const { createTenantBackup, verifyBackupIntegrity, computeBackupChecksum, restoreTenantBackup } = await import("../src/lib/recovery/backup-restore");
  const backup = await createTenantBackup("org_acme_corp");
  results.backupJsonRoundtrip = { originalValid: verifyBackupIntegrity(backup).isValid, jsonValid: verifyBackupIntegrity(JSON.parse(JSON.stringify(backup))).isValid };
  const testData = { ...backup.data, sources: [{ id: "probe", lastHeartbeat: new Date("2025-01-01") }] };
  const changedDate = { ...testData, sources: [{ id: "probe", lastHeartbeat: new Date("2026-01-01") }] };
  results.backupDateChangeUndetected = computeBackupChecksum(testData) === computeBackupChecksum(changedDate);
  const broken = await createTenantBackup("review_audit");
  broken.data.auditRecords[0] = { ...broken.data.auditRecords[0], targetId: "tampered" };
  broken.checksum = computeBackupChecksum(broken.data);
  let restoreRejected = false;
  try { await restoreTenantBackup(broken); } catch { restoreRejected = true; }
  results.restoreValidationAfterOverwrite = { rejected: restoreRejected, originalSurvived: memoryStore.getAuditRecords("review_audit")[0]?.targetId === "probe" };
  console.log(JSON.stringify(results, null, 2));
}
review().catch((error) => { console.error(error); process.exitCode = 1; });
