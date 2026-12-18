/**
 * Safety Guard: Local simulation scripts may ONLY target localhost / 127.0.0.1.
 * Refuses any remote or non-localhost URL to prevent accidental traffic against third parties.
 */
export function assertLocalhostTarget(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid target URL: '${rawUrl}'`);
  }

  const allowedHosts = new Set(["localhost", "127.0.0.1"]);
  if (parsed.protocol !== "http:" || !allowedHosts.has(parsed.hostname)) {
    throw new Error(
      `REFUSED: Simulation target must be http://localhost or http://127.0.0.1. Received '${rawUrl}'.`
    );
  }

  return parsed.origin;
}
