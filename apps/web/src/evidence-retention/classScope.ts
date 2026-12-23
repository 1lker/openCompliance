import type { WorkspaceAccess } from "../api";
import { meets, sectionRequirements, viewRequirements } from "../workspace-session/capabilities";
import type { EvidenceRetentionClass } from "./types";

/**
 * Capability requirement for reading every record of each retention evidence class, matching the API's
 * `require_class_read_access` (`apps/api/crates/audit/src/evidence_retention.rs`).
 */
export const EVIDENCE_CLASS_READ_REQUIRES: Record<EvidenceRetentionClass, string> = {
  connector_receipts: "program_management:workspace | contribution:own_controls",
  uploaded_documents: `${sectionRequirements.evidenceDocuments.requires} & program_management:workspace`,
  people_records: viewRequirements.members!.requires,
  activity_log: viewRequirements.activity!.requires,
};

/** Use the capability map's declaration order for the class picker and scope checks. */
export const EVIDENCE_RETENTION_CLASSES = Object.keys(EVIDENCE_CLASS_READ_REQUIRES) as readonly EvidenceRetentionClass[];

/** Whether the signed-in member's capabilities grant read scope for `evidenceClass`. */
export function canReadEvidenceClass(
  access: WorkspaceAccess,
  evidenceClass: EvidenceRetentionClass,
): boolean {
  return meets(access, EVIDENCE_CLASS_READ_REQUIRES[evidenceClass]);
}

/** Evidence classes the signed-in member can read (and therefore configure, run, or erase with Privacy). */
export function readableEvidenceClasses(access: WorkspaceAccess): EvidenceRetentionClass[] {
  return EVIDENCE_RETENTION_CLASSES.filter((evidenceClass) => canReadEvidenceClass(access, evidenceClass));
}

/** Whether the member can configure retention rules for `evidenceClass`. */
export function canConfigureEvidenceClass(
  access: WorkspaceAccess,
  canConfigureRetention: boolean,
  evidenceClass: EvidenceRetentionClass,
): boolean {
  return canConfigureRetention && canReadEvidenceClass(access, evidenceClass);
}

/**
 * Whether the member can run manual retention for the active scope (`"all"` requires read access
 * to every class because `POST /api/retention/run` with no `evidenceClass` checks all four).
 */
export function canRunRetentionScope(
  access: WorkspaceAccess,
  canConfigureRetention: boolean,
  evidenceClass: EvidenceRetentionClass | "all",
): boolean {
  if (!canConfigureRetention) return false;
  if (evidenceClass === "all") {
    return EVIDENCE_RETENTION_CLASSES.every((item) => canReadEvidenceClass(access, item));
  }
  return canReadEvidenceClass(access, evidenceClass);
}
