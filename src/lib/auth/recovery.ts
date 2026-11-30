import crypto from "crypto";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { hashPassword } from "./password";

const RECOVERY_TOKEN_EXPIRY_MS = 15 * 60 * 1000; // 15 minutes

interface RecoveryTokenRecord {
  tokenHash: string;
  userId: string;
  expiresAt: number;
  used: boolean;
}

// In-memory recovery store for local/offline testing
const memoryTokens = new Map<string, RecoveryTokenRecord>();

function hashToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

/**
 * Generates a cryptographically random, single-use account recovery token.
 * Returns the raw token to be delivered to the user (e.g. via email),
 * while storing ONLY the SHA-256 hash in the database.
 */
export async function createPasswordResetToken(userId: string): Promise<string> {
  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashToken(rawToken);
  const expiresAt = new Date(Date.now() + RECOVERY_TOKEN_EXPIRY_MS);

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    await prisma.passwordResetToken.create({
      data: {
        tokenHash,
        userId,
        expiresAt,
      },
    });
  } else {
    memoryTokens.set(tokenHash, {
      tokenHash,
      userId,
      expiresAt: expiresAt.getTime(),
      used: false,
    });
  }

  return rawToken;
}

/**
 * Validates a recovery token and updates the user's password in constant-time.
 */
export async function completePasswordReset(
  rawToken: string,
  newPasswordPlain: string
): Promise<{ success: boolean; message: string }> {
  const tokenHash = hashToken(rawToken);
  const now = new Date();
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const record = await prisma.passwordResetToken.findUnique({
      where: { tokenHash },
      include: { user: true },
    });

    if (!record || record.usedAt || record.expiresAt < now) {
      return {
        success: false,
        message: "Invalid, expired, or already-used password reset token.",
      };
    }

    const newHash = await hashPassword(newPasswordPlain);

    await prisma.$transaction(async tx => {
      const consumed = await tx.passwordResetToken.updateMany({where:{id:record.id, usedAt:null, expiresAt:{gt:new Date()}}, data:{usedAt:new Date()}});
      if (consumed.count !== 1) throw new Error("Reset token already used");
      await tx.user.update({where:{id:record.userId}, data:{passwordHash:newHash, failedLoginAttempts:0, lockedUntil:null}});
    });

    return {
      success: true,
      message: "Password successfully updated. You may now log in.",
    };
  }

  return {success:false, message:"Password reset requires a database."};
}
