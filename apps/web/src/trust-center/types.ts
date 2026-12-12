import type { components } from "../generated/schema";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";

export type TrustCenterOverview = components["schemas"]["TrustCenterOverview"];
export type TrustCenterSettings = components["schemas"]["TrustCenterSettings"];
export type TrustCenterDocumentStatus = components["schemas"]["TrustCenterDocumentStatus"];
export type TrustCenterDocument = components["schemas"]["TrustCenterDocument"];
export type PublicSubprocessor = components["schemas"]["PublicSubprocessor"];
export type UpdateTrustCenterSettingsBody = components["schemas"]["UpdateTrustCenterSettings"];
export type TrustCenterSettingsResponse = components["schemas"]["TrustCenterSettingsResponse"];
export type PublishTrustCenterDocumentBody = components["schemas"]["PublishTrustCenterDocument"];
export type TrustCenterDocumentResponse = components["schemas"]["TrustCenterDocumentResponse"];
export type WithdrawTrustCenterDocumentBody = components["schemas"]["WithdrawTrustCenterDocument"];

export interface UpdateTrustCenterDocumentBody {
  workspaceId: string;
  memberId: string;
  version?: number;
  publicTitle?: string;
  publicSummary?: string | null;
  confirmNonPublicDisclosure?: boolean;
}

export type TrustCenterDocumentFilter = "all" | "published" | "withdrawn";

/** Input accepted by `publishTrustCenterDocument` (scope and request ID are added by the transport). */
export interface PublishDocumentInput {
  documentId: string;
  version?: number;
  publicTitle?: string;
  publicSummary?: string | null;
  confirmNonPublicDisclosure?: boolean;
}

/** Input accepted by `updateTrustCenterDocument` (scope is added by the transport). */
export interface UpdatePublishedDocumentInput {
  id: string;
  version?: number;
  publicTitle?: string;
  publicSummary?: string | null;
  confirmNonPublicDisclosure?: boolean;
}

/** Input accepted by `updateTrustCenterSettings` (scope is added by the transport). */
export interface UpdateSettingsInput {
  subprocessorsEnabled: boolean;
  title?: string;
  summary?: string | null;
}

export const TRUST_CENTER_TITLE_MAX_CHARS = TITLE_MAX;
export const TRUST_CENTER_SUMMARY_MAX_CHARS = TEXT_MAX;
