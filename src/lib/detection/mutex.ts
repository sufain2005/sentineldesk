/**
 * Process-Level Asynchronous Mutex for Sentinel Desk Detection Engine
 *
 * Prevents race conditions during concurrent event ingestion.
 * When multiple requests arrive simultaneously for the same (organisationId, account, sourceId),
 * they are processed sequentially to guarantee exact threshold evaluation and eliminate
 * duplicate open alert creation.
 */

class KeyedMutex {
  private locks = new Map<string, Promise<void>>();

  /**
   * Executes a task exclusively for the given lock key.
   * Concurrent callers with the same key wait in order.
   */
  async runExclusive<T>(key: string, task: () => Promise<T>): Promise<T> {
    while (this.locks.has(key)) {
      try {
        await this.locks.get(key);
      } catch {
        // Continue even if previous task failed
      }
    }

    let releaseLock!: () => void;
    const lockPromise = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });

    this.locks.set(key, lockPromise);

    try {
      return await task();
    } finally {
      this.locks.delete(key);
      releaseLock();
    }
  }

  /**
   * Helper to compute a standardized lock key for a detection group
   */
  getGroupLockKey(organisationId: string, account: string, eventSourceId: string): string {
    return `detect:${organisationId}:${account.toLowerCase().trim()}:${eventSourceId}`;
  }
}

// Global singleton instance
const globalForMutex = globalThis as unknown as {
  detectionMutex: KeyedMutex | undefined;
};

export const detectionMutex = globalForMutex.detectionMutex ?? new KeyedMutex();

if (process.env.NODE_ENV !== "production") {
  globalForMutex.detectionMutex = detectionMutex;
}

export async function withGroupLock<T>(
  organisationId: string,
  account: string,
  eventSourceId: string,
  task: () => Promise<T>
): Promise<T> {
  const key = detectionMutex.getGroupLockKey(organisationId, account, eventSourceId);
  return detectionMutex.runExclusive(key, task);
}
