import { translate } from "../i18n/auditEngagements";
/**
 * Where the audit opinion lives. Every handoff package carries `OPINION_NOTICE` word for word
 * (`opinionNotice` in handoff.json, `apps/api/crates/audit/src/audit_engagement/handoff.rs`); the
 * engagement screen and the reviewer's disposition form say the same in fewer words. See DESIGN.md,
 * "Page header and wording".
 */
export const OPINION_NOTICE =
  "These records show evidence and the audit team's dispositions on it. The audit opinion or certification decision belongs to the independent auditor or certification body and is not recorded in Open Compliance.";

/** The engagement screen's one fact about the opinion. */
export function opinionFact() { return translate("belongsToTheIndependentAuditorOrCertificationBodyIt"); }

/** Under the reviewer's disposition choices: a disposition is about one record, not the audit. */
export const DISPOSITION_SCOPE = "Your view of this record as evidence. The audit opinion is not recorded here.";
