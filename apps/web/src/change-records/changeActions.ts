import type { WorkspaceAccess } from "../api";
import { meets } from "../workspace-session/capabilities";
import type { ChangeRecord } from "./types";

export const MANAGE_CHANGES_REQUIRES = "program_management:workspace";
export const APPROVE_CHANGES_REQUIRES = "approval:workspace";

export type ChangeActionKind =
  | "edit"
  | "submit"
  | "return_to_draft"
  | "approve"
  | "reject"
  | "implement"
  | "not_carried_out"
  | "close";

export interface ChangePrimaryAction {
  kind: ChangeActionKind;
  labelKey: string;
}

export function canCreateChange(access: WorkspaceAccess): boolean {
  return access.role === "participant" || meets(access, MANAGE_CHANGES_REQUIRES);
}

export function canManageChanges(access: WorkspaceAccess): boolean {
  return meets(access, MANAGE_CHANGES_REQUIRES);
}

export function canApproveChanges(access: WorkspaceAccess): boolean {
  return meets(access, APPROVE_CHANGES_REQUIRES);
}

export function isOwnRequest(access: WorkspaceAccess, record: ChangeRecord): boolean {
  // Service ownership affects review only. Missing server data cannot establish independence.
  return record.requesterMemberId === access.memberId
    || (record.requesterMemberId.startsWith("service:") && record.viewerIsIndependent !== true);
}

export function canEditChange(access: WorkspaceAccess, record: ChangeRecord): boolean {
  if (record.state !== "draft") return false;
  if (canManageChanges(access)) return true;
  return access.role === "participant" && record.requesterMemberId === access.memberId;
}

export function canSubmitChange(access: WorkspaceAccess, record: ChangeRecord): boolean {
  if (record.state !== "draft") return false;
  if (canManageChanges(access)) return true;
  return access.role === "participant" && record.requesterMemberId === access.memberId;
}

export function canReturnToDraft(access: WorkspaceAccess, record: ChangeRecord): boolean {
  if (record.state !== "awaiting_approval") return false;
  if (canManageChanges(access)) return true;
  return access.role === "participant" && record.requesterMemberId === access.memberId;
}

/** Whether the viewer holds the approval capability and this record is in an approvable state. */
export function canReachApproval(access: WorkspaceAccess, record: ChangeRecord): boolean {
  if (!canApproveChanges(access)) return false;
  if (record.state === "awaiting_approval") return true;
  return record.changeType === "emergency" && record.state === "implemented" && record.approvedAt === null;
}

export function canApproveChangeIndependently(access: WorkspaceAccess, record: ChangeRecord): boolean {
  return canReachApproval(access, record) && !isOwnRequest(access, record)
    && record.independentApproverAvailable !== false;
}

export function canRejectChange(access: WorkspaceAccess, record: ChangeRecord): boolean {
  if (!canApproveChanges(access)) return false;
  if (record.requesterMemberId.startsWith("service:") && !canApproveChangeIndependently(access, record)) return false;
  if (record.state === "awaiting_approval") return true;
  return (
    record.changeType === "emergency"
    && record.state === "implemented"
    && record.approvedAt === null
    && !isOwnRequest(access, record)
  );
}

/**
 * Operators may record implementation on approved changes, emergency changes (before approval),
 * and unapproved normal changes (which land in `implemented_without_approval` per Acceptance 1).
 */
export function canImplementChange(access: WorkspaceAccess, record: ChangeRecord): boolean {
  if (!canManageChanges(access)) return false;
  if (record.state === "approved") return true;
  if (record.state === "draft" || record.state === "awaiting_approval") {
    return record.changeType === "emergency" || record.changeType === "normal";
  }
  return false;
}

/** Whether the viewer may end this approved change as not carried out. */
export function canRecordNotCarriedOut(access: WorkspaceAccess, record: ChangeRecord): boolean {
  return canManageChanges(access) && record.state === "approved";
}

export function canCloseChange(
  access: WorkspaceAccess,
  record: ChangeRecord,
  allowSoloEmergencyClose = false,
): boolean {
  if (!canManageChanges(access)) return false;
  if (record.state === "implemented_without_approval") return true;
  if (record.state === "implemented") {
    return record.changeType !== "emergency" || record.approvedAt !== null || allowSoloEmergencyClose;
  }
  return false;
}

/** The single state-appropriate primary action for a change record (DESIGN.md 4.6). */
export function resolveChangePrimaryAction(
  access: WorkspaceAccess,
  record: ChangeRecord,
  allowSoloEmergencyClose = false,
): ChangePrimaryAction | null {
  if (record.state === "draft") {
    if (record.changeType === "emergency" && canImplementChange(access, record)) {
      return { kind: "implement", labelKey: "changes.recordImplementation" };
    }
    if (canSubmitChange(access, record)) {
      return { kind: "submit", labelKey: "changes.submit" };
    }
    return null;
  }
  if (record.state === "awaiting_approval") {
    if (canApproveChangeIndependently(access, record)) {
      return { kind: "approve", labelKey: "changes.approve" };
    }
    if (record.changeType === "emergency" && canImplementChange(access, record)) {
      return { kind: "implement", labelKey: "changes.recordImplementation" };
    }
    return null;
  }
  if (record.state === "approved") {
    return canImplementChange(access, record)
      ? { kind: "implement", labelKey: "changes.recordImplementation" }
      : null;
  }
  if (record.state === "implemented") {
    if (record.changeType === "emergency" && record.approvedAt === null) {
      if (canApproveChangeIndependently(access, record)) {
        return { kind: "approve", labelKey: "changes.approveEmergency" };
      }
      return canCloseChange(access, record, allowSoloEmergencyClose)
        ? { kind: "close", labelKey: "changes.closeWithoutApproval" }
        : null;
    }
    return canCloseChange(access, record, allowSoloEmergencyClose)
      ? { kind: "close", labelKey: "changes.close" }
      : null;
  }
  if (record.state === "implemented_without_approval") {
    return canCloseChange(access, record, allowSoloEmergencyClose)
      ? { kind: "close", labelKey: "changes.close" }
      : null;
  }
  return null;
}

/** Whether the requester is looking at an approvable record they cannot self-approve. */
export function isBlockedSelfApproval(access: WorkspaceAccess, record: ChangeRecord): boolean {
  return canReachApproval(access, record) && isOwnRequest(access, record);
}

/**
 * Whether the requester is viewing their own submitted change (or implemented emergency change)
 * that is waiting on another operator to approve.
 */
export function isAwaitingOtherApprover(access: WorkspaceAccess, record: ChangeRecord): boolean {
  if (!isOwnRequest(access, record)) return false;
  if (record.state === "awaiting_approval") return true;
  return record.changeType === "emergency" && record.state === "implemented" && record.approvedAt === null;
}
