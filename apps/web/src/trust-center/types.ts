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

export type UpdateTrustCenterDocumentBody = components["schemas"]["UpdateTrustCenterDocument"];
export type TrustCenterDocumentAccess = components["schemas"]["TrustCenterDocumentAccess"];
export type PublicFramework = components["schemas"]["PublicFramework"];
export type TrustCenterFramework = components["schemas"]["TrustCenterFramework"];
export type TrustCenterLink = components["schemas"]["TrustCenterLink"];
export type FrameworkStatus = components["schemas"]["FrameworkStatus"];
export type FrameworkSetting = components["schemas"]["FrameworkSetting"];
export type TrustCenterAccessRequest = components["schemas"]["TrustCenterAccessRequest"];
export type AccessRequestStatus = components["schemas"]["AccessRequestStatus"];
export type AccessRequestDocument = components["schemas"]["AccessRequestDocument"];

export type TrustCenterDocumentFilter = "all" | "published" | "withdrawn";

/** Input accepted by `publishTrustCenterDocument` (scope and request ID are added by the transport). */
export interface PublishDocumentInput {
  documentId: string;
  version?: number;
  publicTitle?: string;
  publicSummary?: string | null;
  confirmNonPublicDisclosure?: boolean;
  access?: TrustCenterDocumentAccess;
}

/** Input accepted by `updateTrustCenterDocument` (scope is added by the transport). */
export interface UpdatePublishedDocumentInput {
  id: string;
  version?: number;
  publicTitle?: string;
  publicSummary?: string | null;
  confirmNonPublicDisclosure?: boolean;
  access?: TrustCenterDocumentAccess;
}

/** Input accepted by `updateTrustCenterSettings` (scope is added by the transport). */
export interface UpdateSettingsInput {
  subprocessorsEnabled: boolean;
  title?: string;
  summary?: string | null;
  frameworksEnabled?: boolean;
  ndaText?: string | null;
  accessDays?: number;
  contactEmail?: string | null;
  privacyUrl?: string | null;
  links?: TrustCenterLink[];
  autoApproveDomains?: string[];
  frameworks?: FrameworkSetting[];
}

/** A decision on an access request; `accessUrl` is present once after an approval or new link. */
export interface AccessRequestDecisionResult {
  request: TrustCenterAccessRequest;
  accessUrl?: string;
}

export const documentAccessLabels: Record<TrustCenterDocumentAccess, string> = {
  public: "Anyone",
  on_request: "On request",
};

export const TRUST_CENTER_NDA_MAX_CHARS = 10_000;
export const TRUST_CENTER_ACCESS_DAYS_MAX = 365;

export const TRUST_CENTER_TITLE_MAX_CHARS = TITLE_MAX;
export const TRUST_CENTER_SUMMARY_MAX_CHARS = TEXT_MAX;
