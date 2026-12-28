import type { components } from "../../generated/schema";

export type PublicTrustCenter = components["schemas"]["PublicTrustCenter"];
export type PublicTrustCenterDocument = components["schemas"]["PublicTrustCenterDocument"];
export type PublicTrustCenterPolicy = components["schemas"]["PublicTrustCenterPolicy"];
export type PublicSubprocessor = components["schemas"]["PublicSubprocessor"];
export type PublicFramework = components["schemas"]["PublicFramework"];
export type PublicCertificate = components["schemas"]["PublicCertificate"];
export type TrustCenterLink = components["schemas"]["TrustCenterLink"];
export type FrameworkStatus = components["schemas"]["FrameworkStatus"];
export type PublicAccessGrant = components["schemas"]["PublicAccessGrant"];
export type GrantedDocument = components["schemas"]["GrantedDocument"];
export type TrustCenterFaq = components["schemas"]["TrustCenterFaq"];
export type TrustCenterCommitment = components["schemas"]["TrustCenterCommitment"];
export type CommitmentIcon = components["schemas"]["CommitmentIcon"];
export type BrandAccent = components["schemas"]["BrandAccent"];

/** Every accent a Trust Center can take, in the order the settings offer them. */
export const BRAND_ACCENTS = ["blue", "violet", "teal", "cyan", "pink", "orange", "amber"] as const satisfies readonly BrandAccent[];

/** Every design a Trust Center's public page can take, in the order the settings offer them. */
export type PublicDesign = components["schemas"]["PageDesign"];
export const PUBLIC_DESIGNS = ["classic", "sidebar", "grid"] as const satisfies readonly PublicDesign[];
export type PublicProcessingRole = components["schemas"]["ProcessingRole"];
export type PublicVendorStatus = components["schemas"]["VendorStatus"];

export const publicProcessingRoleLabels: Record<PublicProcessingRole, string> = {
  none: "role.none",
  processor: "role.processor",
  subprocessor: "role.subprocessor",
};

/** Explicit view state for the anonymous public Trust Center page. */
export type PublicTrustCenterState =
  | { kind: "loading" }
  | { kind: "not_found" }
  | { kind: "error"; retry: () => void; isFetching: boolean }
  | {
    kind: "ready";
    data: PublicTrustCenter;
    refreshFailed: boolean;
    loadedAt: string | null;
    retry: () => void;
    isFetching: boolean;
  };
