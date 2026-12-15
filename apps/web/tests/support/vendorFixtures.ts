import type { components } from "../../src/generated/schema";
import { person } from "./people";

type Vendor = components["schemas"]["Vendor"];

/** One register vendor as the API returns it, for specs that only need a vendor to pick. */
export function vendorFixture(id: string, name: string): Vendor {
  return {
    id, name, service: "Transactional email for receipts", ownerMemberId: "priya-shah",
    owner: person("priya-shah", "Priya Shah"), status: "proposed", dataShared: "none", processingRole: "processor", country: "Ireland",
    contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null,
    tier: "low", tierAnswers: { system_access: "no" }, tierAssessedOn: "2026-11-02", lastReviewedOn: null,
    nextReviewOn: null, reviewState: "not_scheduled", certificateState: "no_certificate", certificateName: null,
    certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null, approvalConditions: null,
    endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "tiered", revision: 2,
    legalEntity: null, website: null, trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
    catalogVendorId: null,
    createdAt: "2026-11-02T09:00:00Z", createdByMemberId: "priya-shah", revisedAt: "2026-11-02T09:05:00Z",
    revisedByMemberId: "priya-shah", revisedBy: person("priya-shah", "Priya Shah"),
  };
}

export const tieringFixture = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [{
    id: "system_access",
    text: "Does the vendor get access to your systems or networks?",
    source: "ISO/IEC 27001:2022 A.5.19 and A.5.20; SOC 2 CC9.2",
    options: [{ id: "no", label: "No", tier: "low" }, { id: "yes", label: "Yes", tier: "medium" }],
  }],
  tiers: [{ id: "low", reviewInterval: "yearly", reviewMustExamineOneOf: ["report"], source: "GDPR Art. 28(3)(h)" }],
} satisfies components["schemas"]["Tiering"];
