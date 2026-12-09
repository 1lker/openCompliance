import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { isValidSha256 } from "../audit-engagements/helpers";
import type { components } from "../generated/schema";
import { sameAccess } from "../shared/access";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isPositiveSafeInteger,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { RetentionScopeError } from "./transport";

export type RedactionRecord = components["schemas"]["RedactionRecord"];
export type RedactionResponse = components["schemas"]["RedactionResponse"];
export type RedactionListResponse = {
  access: WorkspaceAccess;
  originalDigest: string;
  redactions: RedactionRecord[];
  nextBefore: string | null;
};

export function isRedactionRecord(value: unknown): value is RedactionRecord {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && (value.targetKind === "document_version" || value.targetKind === "check_receipt")
    && typeof value.originalDigest === "string"
    && isValidSha256(value.originalDigest)
    && typeof value.redactedDigest === "string"
    && isValidSha256(value.redactedDigest)
    && isStringArray(value.redactedFields)
    && typeof value.reason === "string"
    && isTimestamp(value.createdAt)
    && isRecord(value.createdBy)
    && isNonEmptyString(value.createdBy.id)
    && typeof value.createdBy.displayName === "string"
    && (value.createdBy.active === undefined || typeof value.createdBy.active === "boolean")
    && (value.documentId === undefined || value.documentId === null || isNonEmptyString(value.documentId))
    && (value.documentVersion === undefined || value.documentVersion === null || isPositiveSafeInteger(value.documentVersion))
    && (value.checkId === undefined || value.checkId === null || isNonEmptyString(value.checkId))
    && (value.evidenceRevisionDigest === undefined
      || value.evidenceRevisionDigest === null
      || (typeof value.evidenceRevisionDigest === "string" && isValidSha256(value.evidenceRevisionDigest)))
    && (value.redactedFileName === undefined || isNullableString(value.redactedFileName))
    && (value.redactedContentType === undefined || isNullableString(value.redactedContentType))
    && (value.redactedSizeBytes === undefined || value.redactedSizeBytes === null || isNonNegativeSafeInteger(value.redactedSizeBytes));
}

function verifyRedactionPayloadAccess(
  payload: Record<string, unknown>,
  expectedAccess: WorkspaceAccess,
): WorkspaceAccess {
  let access: WorkspaceAccess;
  try {
    access = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new RetentionScopeError();
  }
  if (!sameAccess(expectedAccess, access)) {
    throw new RetentionScopeError();
  }
  return access;
}

export function decodeRedactionResponse(
  payload: unknown,
  expectedAccess: WorkspaceAccess,
  errorMessage: string,
): RedactionResponse {
  if (!isRecord(payload)) throw new Error(errorMessage);
  const access = verifyRedactionPayloadAccess(payload, expectedAccess);
  if (!isRedactionRecord(payload.redaction)) {
    throw new Error(errorMessage);
  }
  return { access, redaction: payload.redaction };
}

export function decodeRedactionListResponse(
  payload: unknown,
  expectedAccess: WorkspaceAccess,
  errorMessage: string,
): RedactionListResponse {
  if (!isRecord(payload)) throw new Error(errorMessage);
  const access = verifyRedactionPayloadAccess(payload, expectedAccess);
  if (
    typeof payload.originalDigest !== "string"
    || !isValidSha256(payload.originalDigest)
    || !Array.isArray(payload.redactions)
    || !payload.redactions.every(isRedactionRecord)
    || (payload.nextBefore !== null && !isNonEmptyString(payload.nextBefore))
  ) {
    throw new Error(errorMessage);
  }
  return {
    access,
    originalDigest: payload.originalDigest,
    redactions: payload.redactions,
    nextBefore: payload.nextBefore,
  };
}
