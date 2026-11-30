export async function sendEmail(to: string, subject: string, text: string): Promise<void> {
  const endpoint = process.env.EMAIL_GATEWAY_URL;
  const token = process.env.EMAIL_GATEWAY_TOKEN;
  if (!endpoint || !token || new URL(endpoint).protocol !== "https:") throw new Error("Email transport is not configured");
  const response = await fetch(endpoint, {method:"POST", redirect:"error", signal:AbortSignal.timeout(10000), headers:{"content-type":"application/json", authorization:`Bearer ${token}`}, body:JSON.stringify({to, subject, text})});
  if (!response.ok) throw new Error("Email gateway rejected delivery");
}
