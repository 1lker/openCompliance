import type { components } from "../generated/schema";
import { isProgramRecordId, isRecord, isTimestamp, isTrimmedText } from "../shared/decoders";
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
export type TrustCenterPolicy = components["schemas"]["TrustCenterPolicy"];
export type PublishTrustCenterPolicyBody = components["schemas"]["PublishTrustCenterPolicy"];
export type WithdrawTrustCenterPolicyBody = components["schemas"]["WithdrawTrustCenterPolicy"];
export type UnprovenStatus = components["schemas"]["UnprovenStatus"];
export type WithdrawTrustCenterDocumentBody = components["schemas"]["WithdrawTrustCenterDocument"];

export type UpdateTrustCenterDocumentBody = components["schemas"]["UpdateTrustCenterDocument"];
export type TrustCenterDocumentAccess = components["schemas"]["TrustCenterDocumentAccess"];
export type PublicFramework = components["schemas"]["PublicFramework"];
export type TrustCenterFramework = components["schemas"]["TrustCenterFramework"];
export type TrustCenterLink = components["schemas"]["TrustCenterLink"];
export type FrameworkStatus = components["schemas"]["FrameworkStatus"];
export type FrameworkSetting = components["schemas"]["FrameworkSetting"];
export type TrustCenterAccessRequest = components["schemas"]["TrustCenterAccessRequest"];
/** What the API answers in place of an exempt address that was erased with its requester. */
export const ERASED_DETAIL = "—";
/** Who a request is from: their name, or their organisation once their details were erased. */
export const requesterLabel = (request: TrustCenterAccessRequest) => request.requesterName ?? request.organisation;
export type AccessRequestStatus = components["schemas"]["AccessRequestStatus"];
export type AccessRequestDocument = components["schemas"]["AccessRequestDocument"];
export type BrandAccent = components["schemas"]["BrandAccent"];
export type PageDesign = components["schemas"]["PageDesign"];
export type TrustCenterFaq = components["schemas"]["TrustCenterFaq"];
export type PublicSection = components["schemas"]["PublicSection"];
export type TrustCenterCommitment = components["schemas"]["TrustCenterCommitment"];
export type CommitmentIcon = components["schemas"]["CommitmentIcon"];
export type CustomDomain = components["schemas"]["CustomDomain"];
export type CheckCustomDomainBody = components["schemas"]["CheckCustomDomain"];
export type TrustCenterUpdate = components["schemas"]["TrustCenterUpdate"];
export type TrustCenterUpdatePage = components["schemas"]["TrustCenterUpdatePage"];
export type PublishTrustCenterUpdate = components["schemas"]["PublishTrustCenterUpdate"];
export type PublishUpdateInput = Pick<PublishTrustCenterUpdate, "requestId" | "title" | "body">;

export const UPDATE_TITLE_MAX = TITLE_MAX;
export const UPDATE_BODY_MAX = 4_000;

/** The same public fields appear on the visitor page and in the operator's publication history. */
export function isTrustCenterUpdate(value: unknown): value is TrustCenterUpdate {
  return isRecord(value)
    && isProgramRecordId(value.id)
    && isTrimmedText(value.title, UPDATE_TITLE_MAX)
    && isTrimmedText(value.body, UPDATE_BODY_MAX)
    && isTimestamp(value.publishedAt);
}

/** Every accent a Trust Center can take, with its name, in the order the settings offer them. */
export const brandAccentLabels: Record<BrandAccent, string> = {
  blue: "accent.blue",
  violet: "accent.violet",
  teal: "accent.teal",
  cyan: "accent.cyan",
  pink: "accent.pink",
  orange: "accent.orange",
  amber: "accent.amber",
};

/** Every design the public page can take, with its name, in the order the settings offer them. */
export const pageDesignLabels: Record<PageDesign, string> = {
  classic: "design.classic",
  sidebar: "design.sidebar",
  grid: "design.grid",
};

/** Largest favicon the server takes, in bytes. */
export const TRUST_CENTER_FAVICON_MAX_BYTES = 32 * 1024;
export const TRUST_CENTER_COMMITMENT_MAX = 12;
export const TRUST_CENTER_COMMITMENT_TITLE_MAX_CHARS = 120;
export const TRUST_CENTER_COMMITMENT_DESCRIPTION_MAX_CHARS = 600;
export const TRUST_CENTER_COMMITMENT_GROUP_MAX_CHARS = 80;
export const TRUST_CENTER_COMMITMENT_LABEL_MAX_CHARS = 40;
export const TRUST_CENTER_FAQ_MAX = 50;
export const TRUST_CENTER_FAQ_QUESTION_MAX_CHARS = 300;
export const TRUST_CENTER_FAQ_ANSWER_MAX_CHARS = 4_000;

export type TrustCenterDocumentFilter = "all" | "published" | "withdrawn";

/** Input accepted by `publishTrustCenterDocument` (scope and request ID are added by the transport). */
export interface PublishDocumentInput {
  documentId: string;
  version?: number;
  publicTitle?: string;
  publicSummary?: string | null;
  confirmNonPublicDisclosure?: boolean;
  /** Accepts that an encrypted PDF shared on request is sent as uploaded, without the line that names its requester. */
  allowUnstamped?: true;
  access?: TrustCenterDocumentAccess;
  /** The last day the document is valid (`YYYY-MM-DD`). */
  validUntil?: string;
}

/** Input accepted by `publishTrustCenterPolicy` (scope and the publication as read are added by the transport). */
export interface PublishPolicyInput {
  publicSummary: string | null;
  /** Whether each later revision becomes public when it takes effect, instead of waiting for someone to publish it. */
  automaticUpdates: boolean;
}

/** Input accepted by `updateTrustCenterDocument` (scope is added by the transport). */
export interface UpdatePublishedDocumentInput {
  id: string;
  version?: number;
  publicTitle?: string;
  publicSummary?: string | null;
  confirmNonPublicDisclosure?: boolean;
  /** Accepts that an encrypted PDF shared on request is sent as uploaded, without the line that names its requester. */
  allowUnstamped?: true;
  access?: TrustCenterDocumentAccess;
  /** The last day the document is valid; null clears it, omitted keeps it. */
  validUntil?: string | null;
  /** When the publication last changed as the operator read it; the server refuses the update if it changed since. */
  expectedUpdatedAt: string;
}

/** Input accepted by `updateTrustCenterSettings` (scope is added by the transport). */
export interface UpdateSettingsInput {
  publicVisible?: boolean;
  indexingEnabled?: boolean;
  questionnaireUploadsEnabled?: boolean;
  privacyRequestsEnabled?: boolean;
  /** Omitted keeps what the settings that were read say. */
  subprocessorsEnabled?: boolean;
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
  ndaExempt?: string[];
  /** The full list of addresses and domains whose requests are dropped. */
  blockedSenders?: string[];
  brandAccent?: BrandAccent | null;
  /** Omitted keeps the design the page has. */
  design?: PageDesign;
  /** A PNG or ICO file, base64-encoded; null removes the favicon. */
  favicon?: string | null;
  faqs?: TrustCenterFaq[];
  commitments?: TrustCenterCommitment[];
  /** The full list of sections the public page leaves out. */
  hiddenSections?: PublicSection[];
  /** The organisation's own domain for the page; null removes it. */
  customDomain?: string | null;
}

export const ACCESS_LINK_EMAILS = ["sent", "failed", "not_set_up", "paused"] as const satisfies readonly components["schemas"]["LinkEmail"][];
export type AccessLinkEmail = components["schemas"]["LinkEmail"];

/** A decision on an access request; `accessUrl` is present once after an approval or new link. */
export interface AccessRequestDecisionResult {
  request: TrustCenterAccessRequest;
  accessUrl?: string;
  /** Whether the link was also emailed to the requester; present with `accessUrl`. */
  linkEmail?: AccessLinkEmail;
}

export const TRUST_CENTER_NDA_MAX_CHARS = 10_000;
export const TRUST_CENTER_ACCESS_DAYS_MAX = 365;

export const TRUST_CENTER_TITLE_MAX_CHARS = TITLE_MAX;
export const TRUST_CENTER_SUMMARY_MAX_CHARS = TEXT_MAX;
