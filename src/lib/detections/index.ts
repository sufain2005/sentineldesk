import "./brute-force";
import "./credential-stuffing";
import "./scanner-recon";
import "./injection-probing";
import "./honeytokens";
import "./correlation";

import { getStateStore } from "@/lib/storage/state-store";
import { getTenantDetectionConfig } from "./tenant-config";
import {
  DetectorEvent,
  evaluateRegisteredDetectors,
  getRegisteredDetectors,
} from "./types";
import { SecurityAlert } from "@/types/security";

export { getRegisteredDetectors };

/**
 * Runs all registered detectors for an ingested security event.
 * Returns all alerts created or updated during evaluation.
 */
export async function runAllDetections(event: DetectorEvent): Promise<SecurityAlert[]> {
  const [thresholds, stateStore] = await Promise.all([
    getTenantDetectionConfig(event.organisationId),
    getStateStore(),
  ]);

  return evaluateRegisteredDetectors(event, {
    organisationId: event.organisationId,
    eventSourceId: event.eventSourceId,
    sourceName: event.sourceName,
    thresholds,
    stateStore,
  });
}
