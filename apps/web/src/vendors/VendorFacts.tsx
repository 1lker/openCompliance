import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { InlineFacts } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { riskLevels, scoreLevel, treatmentStrategies, type RiskLevel, type RiskScore } from "../risk-register/transport";
import type { Vendor, VendorRiskScores, VendorStatus } from "./transport";

/** The `Person` input for a record that carries a member ID and, when known, a name. */
export function person(id: string, name: string | null) {
  return { id, displayName: name ?? "", active: true };
}

/** One assessment as the risk register's rows read it: its rating and its scores, `High risk (4 × 3)`. */
export function riskScoresText(scores: VendorRiskScores | null | undefined): string | null {
  if (!scores) return null;
  const order: RiskLevel[] = ["low", "medium", "high"];
  const bands = [scoreLevel(scores.likelihood as RiskScore), scoreLevel(scores.impact as RiskScore)];
  const band = order[Math.max(...bands.map((level) => order.indexOf(level)))] ?? "high";
  return `${riskLevels[band]} risk (${scores.likelihood} × ${scores.impact})`;
}

/** The vendor's inherent or residual risk, or a muted "Not assessed". */
export function VendorRiskText({ vendor, assessment }: { vendor: Vendor; assessment: "inherent" | "residual" }) {
  const text = riskScoresText(assessment === "inherent" ? vendor.risk?.inherentScores : vendor.risk?.residualScores);
  return <Text color={text ? undefined : "secondary"}>{text ?? "Not assessed"}</Text>;
}

/** How the vendor's risk is treated, or a muted "No treatment". */
export function VendorTreatmentText({ vendor }: { vendor: Vendor }) {
  const treatment = vendor.risk?.treatment;
  return <Text color={treatment ? undefined : "secondary"}>{treatment ? treatmentStrategies[treatment] : "No treatment"}</Text>;
}

export function VendorStatusText({ status }: { status: VendorStatus }) {
  return <LifecycleText kind="vendor" state={status} />;
}

/** Next review date with the time state the server computed. */
export function ReviewDue({ vendor, prefix }: { vendor: Vendor; prefix?: string }) {
  const state = vendor.reviewState === "overdue" ? "overdue" : vendor.reviewState === "due_soon" ? "due_soon" : "none";
  return (
    <DueText date={vendor.reviewState === "not_scheduled" ? null : vendor.nextReviewOn} state={state} prefix={prefix}
      noDateText="No review date" />
  );
}

/** The one cue, in the same words on the vendor list, the peek and the record, that no document backs a certificate. */
export const NO_DOCUMENT = "No document";

/**
 * The certificate from the latest review that recorded one, with its expiry state and, unless `showDocument` is off,
 * the cue that no document backs it. A record's summary strip shows the date alone; the review keeps the cue.
 */
export function CertificateText({ vendor, showDocument = true }: { vendor: Vendor; showDocument?: boolean }) {
  const expiresOn = vendor.certificateExpiresOn;
  if (!expiresOn) return <DueText date={null} state="none" noDateText="No certificate" />;
  const due = vendor.status === "ended"
    ? <DueText date={expiresOn} state="none" prefix={vendor.certificateState === "expired" ? "Expired" : "Valid until"} noDateText="No certificate" />
    : (() => {
      const state = vendor.certificateState === "expired" ? "expired" : vendor.certificateState === "expiring" ? "expiring" : "none";
      return <DueText date={expiresOn} state={state} prefix={state === "none" ? "Valid until" : undefined} noDateText="No certificate" />;
    })();
  if (showDocument && vendor.certificateDocumented === false) {
    return (
      <InlineFacts
        tone="body"
        items={[due, <Text key="undoc" as="span" type="supporting" color="secondary">{NO_DOCUMENT}</Text>]}
      />
    );
  }
  return due;
}

/**
 * The next review as one fact of a register row's muted meta line, worded and ranked as Controls' rows: a late or near
 * review is ranked by ink, not by a badge, and a vendor with no review date says so.
 */
export function ReviewFact({ vendor }: { vendor: Vendor }) {
  const date = vendor.reviewState === "not_scheduled" ? null : vendor.nextReviewOn;
  if (!date) return <>No review date</>;
  if (vendor.reviewState === "overdue") {
    return <Text type="supporting" color="primary">Review overdue, <DateText value={date} /></Text>;
  }
  if (vendor.reviewState === "due_soon") {
    return <Text type="supporting" color="primary">Review due <DateText value={date} /></Text>;
  }
  return <>Review <DateText value={date} /></>;
}

/**
 * The certificate in a register row's date slot, muted, with an expired or expiring certificate ranked by ink as the
 * review is, and "No document" beside it when no document backs it. An ended vendor's certificate stays muted.
 */
export function CertificateFact({ vendor }: { vendor: Vendor }) {
  const expiresOn = vendor.certificateExpiresOn;
  if (!expiresOn) return <>No certificate</>;
  const date = <DateText value={expiresOn} />;
  const live = vendor.status !== "ended";
  const fact = live && vendor.certificateState === "expired"
    ? <Text type="supporting" color="primary">Certificate expired {date}</Text>
    : live && vendor.certificateState === "expiring"
      ? <Text type="supporting" color="primary">Certificate expires {date}</Text>
      : vendor.certificateState === "expired"
        ? <>Certificate expired {date}</>
        : <>Certificate valid until {date}</>;
  if (vendor.certificateDocumented === false) {
    return <InlineFacts items={[fact, NO_DOCUMENT]} />;
  }
  return fact;
}
