import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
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
    return translate("recovery.time.seconds", { seconds: formatInlineCount(durationSeconds) });
  }
  const totalMinutes = Math.floor(durationSeconds / 60);
  const seconds = durationSeconds % 60;
  if (totalMinutes < 60) {
    return translate(seconds === 0 ? "recovery.time.minutes" : "recovery.time.minutesSeconds", {
      minutes: formatInlineCount(totalMinutes), seconds: formatInlineCount(seconds),
    });
  }
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return translate(minutes === 0 ? "recovery.time.hours" : "recovery.time.hoursMinutes", {
    hours: formatInlineCount(hours), minutes: formatInlineCount(minutes),
  });
}

export const DATABASE_STATE_KEYS: Record<RecoveryDatabaseState, string> = {
  current: "recovery.options.db.current",
  pending: "recovery.options.db.pending",
  empty: "recovery.options.db.empty",
  incompatible: "recovery.options.db.incompatible",
  unavailable: "recovery.options.db.unavailable",
};

export const TRANSIENT_SIGN_IN_KEYS: Record<RecoveryTransientSignIn, string> = {
  absent: "recovery.options.transient.absent",
  present: "recovery.options.transient.present",
  not_checked: "recovery.options.transient.not_checked",
};

export const PRIVATE_EVIDENCE_KEYS: Record<RecoveryPrivateEvidence, string> = {
  verified: "recovery.options.privateEvidence.verified",
  not_referenced: "recovery.options.privateEvidence.not_referenced",
  store_required: "recovery.options.privateEvidence.store_required",
  invalid_store: "recovery.options.privateEvidence.invalid_store",
  unverified: "recovery.options.privateEvidence.unverified",
  not_checked: "recovery.options.privateEvidence.not_checked",
};

export const ENCRYPTION_SECRET_KEYS: Record<RecoveryEncryptionSecret, string> = {
  verified: "recovery.options.encryptionSecret.verified",
  not_referenced: "recovery.options.encryptionSecret.not_referenced",
  secret_required: "recovery.options.encryptionSecret.secret_required",
  invalid_secret: "recovery.options.encryptionSecret.invalid_secret",
  unverified: "recovery.options.encryptionSecret.unverified",
  not_checked: "recovery.options.encryptionSecret.not_checked",
};
