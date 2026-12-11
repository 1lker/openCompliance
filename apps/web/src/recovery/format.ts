import type {
  RecoveryDatabaseState,
  RecoveryEncryptionSecret,
  RecoveryPrivateEvidence,
  RecoveryTransientSignIn,
} from "./transport";

export const DRILL_PEEK_PREFIX = "drill:";

export function formatDrillPeekParam(drillId: string): string {
  return `${DRILL_PEEK_PREFIX}${drillId}`;
}

export function parseDrillPeekParam(value: string | null): string | null {
  if (!value || !value.startsWith(DRILL_PEEK_PREFIX)) return null;
  const id = value.slice(DRILL_PEEK_PREFIX.length).trim();
  return id.length > 0 ? id : null;
}

/** Formats a restore drill duration in seconds into concise human text (e.g. `42 s`, `4 min 12 s`, `1 h 15 min`). */
export function formatDrillDuration(durationSeconds: number): string {
  if (durationSeconds < 60) {
    return `${durationSeconds} s`;
  }
  const totalMinutes = Math.floor(durationSeconds / 60);
  const seconds = durationSeconds % 60;
  if (totalMinutes < 60) {
    return seconds === 0 ? `${totalMinutes} min` : `${totalMinutes} min ${seconds} s`;
  }
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return minutes === 0 ? `${hours} h` : `${hours} h ${minutes} min`;
}

export const DATABASE_STATE_LABELS: Record<RecoveryDatabaseState, string> = {
  current: "Current",
  pending: "Migrations pending",
  empty: "Empty",
  incompatible: "Incompatible",
  unavailable: "Unavailable",
};

export const TRANSIENT_SIGN_IN_LABELS: Record<RecoveryTransientSignIn, string> = {
  absent: "Absent",
  present: "Present",
  not_checked: "Not checked",
};

export const PRIVATE_EVIDENCE_LABELS: Record<RecoveryPrivateEvidence, string> = {
  verified: "Verified",
  not_referenced: "None referenced",
  store_required: "Evidence store required",
  invalid_store: "Invalid evidence store",
  unverified: "Unverified",
  not_checked: "Not checked",
};

export const ENCRYPTION_SECRET_LABELS: Record<RecoveryEncryptionSecret, string> = {
  verified: "Verified",
  not_referenced: "None referenced",
  secret_required: "Encryption secret required",
  invalid_secret: "Invalid encryption secret",
  unverified: "Unverified",
  not_checked: "Not checked",
};
