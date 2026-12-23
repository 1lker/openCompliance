import { useTranslation } from "react-i18next";
import { formatInlineCount, signalCount, translate } from "./labels";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { InlineFacts } from "../ui/layout";
import { LateFact } from "../ui/layout/RowFacts";
import { DueText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { scoreLevel, type RiskLevel, type RiskScore } from "../risk-register/transport";
import { statusLabels, tierLabels } from "./transport";
import type { Vendor, VendorRiskScores, VendorSignalSummary, VendorStatus } from "./transport";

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
  return translate("riskScore", { level: tierLabels[band], likelihood: formatInlineCount(scores.likelihood), impact: formatInlineCount(scores.impact) });
}

/** The vendor's inherent or residual risk, or a muted "Not assessed". */
export function VendorRiskText({ vendor, assessment }: { vendor: Vendor; assessment: "inherent" | "residual" }) {
  const { t: tVendor } = useTranslation("vendors");
  const text = riskScoresText(assessment === "inherent" ? vendor.risk?.inherentScores : vendor.risk?.residualScores);
  return <Text color={text ? undefined : "secondary"}>{text ?? tVendor("notAssessed")}</Text>;
}

/** How the vendor's risk is treated, or a muted "No treatment". */
export function VendorTreatmentText({ vendor }: { vendor: Vendor }) {
  const { t: tVendor } = useTranslation("vendors");
  const treatment = vendor.risk?.treatment;
  return <Text color={treatment ? undefined : "secondary"}>{treatment ? tVendor(treatment) : tVendor("noTreatment")}</Text>;
}

export function VendorStatusText({ status }: { status: VendorStatus }) {
  useTranslation("vendors");
  return <StatusMark form={lifecycleEntry("vendor", status).form} label={statusLabels[status]} />;
}

/** Next review date with the time state the server computed. */
export function ReviewDue({ vendor, prefix }: { vendor: Vendor; prefix?: string }) {
  const { t: tVendor } = useTranslation("vendors");
  const state = vendor.reviewState === "overdue" ? "overdue" : vendor.reviewState === "due_soon" ? "due_soon" : "none";
  return (
    <DueText date={vendor.reviewState === "not_scheduled" ? null : vendor.nextReviewOn} state={state} prefix={prefix}
      noDateText={tVendor("noReviewDate")} />
  );
}

/**
 * The certificate from the latest review that recorded one, with its expiry state and, unless `showDocument` is off,
 * the cue that no document backs it. A record's summary strip shows the date alone; the review keeps the cue.
 */
export function CertificateText({ vendor, showDocument = true }: { vendor: Vendor; showDocument?: boolean }) {
  const { t: tVendor } = useTranslation("vendors");
  const expiresOn = vendor.certificateExpiresOn;
  if (!expiresOn) return <DueText date={null} state="none" noDateText={tVendor("noCertificate")} />;
  const due = vendor.status === "ended"
    ? <DueText date={expiresOn} state="none" prefix={vendor.certificateState === "expired" ? tVendor("expired") : tVendor("validUntil")} noDateText={tVendor("noCertificate")} />
    : (() => {
      const state = vendor.certificateState === "expired" ? "expired" : vendor.certificateState === "expiring" ? "expiring" : "none";
      return <DueText date={expiresOn} state={state} prefix={state === "none" ? tVendor("validUntil") : undefined} noDateText={tVendor("noCertificate")} />;
    })();
  if (showDocument && vendor.certificateDocumented === false) {
    return (
      <InlineFacts
        tone="body"
        items={[due, <Text key="undoc" as="span" type="supporting" color="secondary">{tVendor("noDocument")}</Text>]}
      />
    );
  }
  return due;
}

/**
 * The next review as one fact of a register row's muted meta line, worded and ranked as Controls' rows: a late review
 * takes the red of every late date, a near one primary ink, and neither takes a badge, and a vendor with no review date says so.
 */
export function ReviewFact({ vendor, inColumn = false }: { vendor: Vendor; inColumn?: boolean }) {
  const { t: tVendor } = useTranslation("vendors");
  const date = vendor.reviewState === "not_scheduled" ? null : vendor.nextReviewOn;
  if (!date) return <>{tVendor("noReviewDate")}</>;
  if (vendor.reviewState === "overdue") {
    return <LateFact>{tVendor("reviewOverdue")} <DateText value={date} /></LateFact>;
  }
  if (vendor.reviewState === "due_soon") {
    return <Text type="supporting" color="primary">{tVendor("reviewDue")} <DateText value={date} /></Text>;
  }
  return inColumn ? <DateText value={date} /> : <>{tVendor("review")} <DateText value={date} /></>;
}

/**
 * The certificate in a register row's date slot, muted, with an expired or expiring certificate ranked by ink as the
 * review is, and "No document" beside it when no document backs it. An ended vendor's certificate stays muted.
 */
export function CertificateFact({ vendor }: { vendor: Vendor }) {
  const { t: tVendor } = useTranslation("vendors");
  const expiresOn = vendor.certificateExpiresOn;
  if (!expiresOn) return <>{tVendor("noCertificate")}</>;
  const date = <DateText value={expiresOn} />;
  const live = vendor.status !== "ended";
  const fact = live && vendor.certificateState === "expired"
    ? <Text type="supporting" color="primary">{tVendor("certificateExpired")} {date}</Text>
    : live && vendor.certificateState === "expiring"
      ? <Text type="supporting" color="primary">{tVendor("certificateExpires")} {date}</Text>
      : vendor.certificateState === "expired"
        ? <>{tVendor("certificateExpired")} {date}</>
        : <>{tVendor("certificateValidUntil")} {date}</>;
  if (vendor.certificateDocumented === false) {
    return <InlineFacts items={[fact, tVendor("noDocument")]} />;
  }
  return fact;
}

/** How many public signals hold, with when the oldest listed domain was read. */
export function SignalFact({ summary }: { summary: VendorSignalSummary }) {
  const { t: tVendor } = useTranslation("vendors");
  return (
    <>
      {signalCount(summary)}
      {summary.readAt && <>{tVendor("readDate")} <DateText value={summary.readAt} /></>}
    </>
  );
}
