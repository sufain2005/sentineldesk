import { SessionPayload, SUDO_MAX_AGE_SECONDS, createSessionToken } from "./session";

export class ReauthenticationRequiredError extends Error {
  constructor(
    message = "Sensitive operation requires recent reauthentication. Please confirm your password."
  ) {
    super(message);
    this.name = "ReauthenticationRequiredError";
  }
}

/**
 * Checks if the current session possesses an active sudo / re-authentication grant.
 * Sudo mode expires 5 minutes after password re-entry.
 */
export function isSudoActive(session: SessionPayload): boolean {
  if (!session.sudoUntil) return false;
  const nowSeconds = Math.floor(Date.now() / 1000);
  return session.sudoUntil > nowSeconds;
}

/**
 * Asserts that sudo mode is active, throwing ReauthenticationRequiredError if expired.
 */
export function assertSudoActive(session: SessionPayload): void {
  if (!isSudoActive(session)) {
    throw new ReauthenticationRequiredError();
  }
}

/**
 * Issues an elevated session token granting sudo privileges for 5 minutes.
 */
export async function issueSudoSessionToken(session: SessionPayload): Promise<string> {
  const sudoUntil = Math.floor(Date.now() / 1000) + SUDO_MAX_AGE_SECONDS;
  const elevatedPayload: SessionPayload = {
    ...session,
    sudoUntil,
  };
  return createSessionToken(elevatedPayload);
}
