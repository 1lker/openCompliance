import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { TightStack } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { StatusMark, type StatusForm } from "../ui/status/StatusMark";
import {
  acceptanceStateLabels,
  falsePositiveStateLabels,
  formatCvssScore,
  severityLabels,
  severityScaleLabels,
  statusLabels,
  timelinessLabels,
} from "./labels";
import type {
  FalsePositiveProposalState,
  Vulnerability,
  VulnerabilityAcceptanceState,
  VulnerabilityStatus,
  VulnerabilityTimeliness,
} from "./types";

const STATUS_FORMS: Record<VulnerabilityStatus, Exclude<StatusForm, "badge">> = {
  open: "progress",
  in_progress: "progress",
  fixed: "done",
  accepted: "plain",
  false_positive: "plain",
};

/** Vulnerability lifecycle state rendered via DESIGN.md 2.1–2.3 forms (never a Badge). */
export function VulnerabilityStatusText({ status }: { status: VulnerabilityStatus }) {
  useTranslation("security-operations");
  const form = STATUS_FORMS[status];
  return form === "plain"
    ? <StatusMark form="plain" label={statusLabels[status]} />
    : <StatusMark form={form} label={statusLabels[status]} />;
}

/**
 * Timeliness / SLA outcome kept strictly distinct between On time, Late, and Open past due
 * (IAN-121: "States on time, late and open past due are separate and late stays late.").
 */
export function VulnerabilityTimelinessText({
  timeliness,
  everClosedLate = false,
}: {
  timeliness: VulnerabilityTimeliness;
  everClosedLate?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  const detail = everClosedLate && timeliness !== "late" ? t("vulnerabilities.previouslyClosedLate") : undefined;
  switch (timeliness) {
    case "within_deadline":
      return <StatusMark form="plain" label={timelinessLabels.within_deadline} detail={detail} />;
    case "due_soon":
      return <StatusMark form="plain" label={timelinessLabels.due_soon} detail={detail} />;
    case "open_past_due":
      return <StatusMark form="attention" label={timelinessLabels.open_past_due} detail={detail} />;
    case "on_time":
      return <StatusMark form="done" label={timelinessLabels.on_time} detail={detail} />;
    case "late":
      return <StatusMark form="attention" label={timelinessLabels.late} />;
    case "accepted":
      return <StatusMark form="plain" label={timelinessLabels.accepted} detail={detail} />;
    case "false_positive":
      return <StatusMark form="plain" label={timelinessLabels.false_positive} detail={detail} />;
  }
}

/**
 * Policy deadline cell showing the immutable due date paired with its server-computed time state
 * or permanent on-time/late closure record.
 */
export function VulnerabilityDueCell({ vulnerability }: { vulnerability: Vulnerability }) {
  const { t } = useTranslation("security-operations");
  if (vulnerability.status === "fixed") {
    const isLate = vulnerability.closedTimeliness === "late" || vulnerability.timeliness === "late" || vulnerability.everClosedLate;
    const detail = (
      <Trans ns="security-operations" i18nKey="vulnerabilities.dueOnLower" components={{ date: <DateText value={vulnerability.dueDate} /> }} />
    );
    return isLate
      ? <StatusMark form="attention" label={t("vulnerabilities.late")} detail={detail} />
      : <StatusMark form="done" label={t("vulnerabilities.onTime")} detail={detail} />;
  }
  if (vulnerability.status === "accepted") {
    const expiresOn = vulnerability.acceptance?.expiresOn ?? null;
    return (
      <TightStack>
        <DueText date={expiresOn} state={expiresOn ? "expiring" : "none"} noDateText={t("vulnerabilities.accepted")} />
        <Text type="supporting" color="secondary">
          <Trans ns="security-operations" i18nKey="vulnerabilities.dueOn" components={{ date: <DateText value={vulnerability.dueDate} /> }} />
        </Text>
      </TightStack>
    );
  }
  if (vulnerability.status === "false_positive") {
    return (
      <Text color="secondary">
        <Trans ns="security-operations" i18nKey="vulnerabilities.dueOn" components={{ date: <DateText value={vulnerability.dueDate} /> }} />
      </Text>
    );
  }
  const timeState = vulnerability.timeliness === "open_past_due"
    ? "overdue"
    : vulnerability.timeliness === "due_soon"
      ? "due_soon"
      : "none";
  return (
    <TightStack>
      <DueText date={vulnerability.dueDate} state={timeState} prefix={timeState === "none" ? t("vulnerabilities.due") : undefined} />
      {vulnerability.everClosedLate && (
        <Text type="supporting" color="secondary">{t("vulnerabilities.previouslyClosedLate")}</Text>
      )}
    </TightStack>
  );
}

/**
 * Severity in a register row's meta line, ranked by ink as Incidents' severity: only Critical keeps a status mark,
 * High reads in primary ink, Medium and Low stay muted.
 */
export function VulnerabilitySeverityFact({ severity }: { severity: Vulnerability["severity"] }) {
  useTranslation("security-operations");
  const label = severityLabels[severity];
  if (severity === "critical") return <StatusMark form="attention" label={label} />;
  if (severity === "high") return <Text type="supporting" color="primary">{label}</Text>;
  return <>{label}</>;
}

/**
 * The policy deadline in a register row's date slot: an open vulnerability past its deadline reads as the Attention
 * time state (`Overdue · due …`, DESIGN.md 2.2); one near its deadline and a fix that came late read in primary ink;
 * the rest stays muted. Reads the server-computed timeliness and never recomputes it (DESIGN.md pattern 8). The peek
 * and the record keep the marks (`VulnerabilityDueCell`).
 */
export function VulnerabilityDeadlineFact({ vulnerability }: { vulnerability: Vulnerability }) {
  useTranslation("security-operations");
  const due = <Trans ns="security-operations" i18nKey="vulnerabilities.dueOn" components={{ date: <DateText value={vulnerability.dueDate} /> }} />;
  const urgent = (text: ReactNode) => <Text type="supporting" color="primary">{text}</Text>;
  switch (vulnerability.status) {
    case "fixed": {
      const isLate = vulnerability.closedTimeliness === "late" || vulnerability.timeliness === "late" || vulnerability.everClosedLate;
      return isLate
        ? urgent(<Trans ns="security-operations" i18nKey="vulnerabilities.lateDue" components={{ date: <DateText value={vulnerability.dueDate} /> }} />)
        : <Trans ns="security-operations" i18nKey="vulnerabilities.onTimeDue" components={{ date: <DateText value={vulnerability.dueDate} /> }} />;
    }
    case "accepted": {
      const expiresOn = vulnerability.acceptance?.expiresOn ?? null;
      return expiresOn ? <Trans ns="security-operations" i18nKey="vulnerabilities.acceptanceEnds" components={{ date: <DateText value={expiresOn} /> }} /> : due;
    }
    case "false_positive":
      return due;
    default:
      if (vulnerability.timeliness === "open_past_due") {
        return <DueText date={vulnerability.dueDate} state="overdue" size="supporting" />;
      }
      if (vulnerability.timeliness === "due_soon") return urgent(due);
      return due;
  }
}

/**
 * Severity as plain text per DESIGN.md 2.2 (category values carry no status mark or Badge),
 * optionally accompanied by CVSS score and scale as supporting text.
 */
export function VulnerabilitySeverityText({
  vulnerability,
  showScale = false,
}: {
  vulnerability: Pick<Vulnerability, "severity" | "severityScale" | "cvssScore">;
  showScale?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  const scorePart = vulnerability.cvssScore !== null
    ? t("vulnerabilities.scoreScale", { score: formatCvssScore(vulnerability.cvssScore), scale: severityScaleLabels[vulnerability.severityScale] })
    : showScale
      ? severityScaleLabels[vulnerability.severityScale]
      : null;
  return (
    <TightStack>
      <Text>{severityLabels[vulnerability.severity]}</Text>
      {scorePart && <Text type="supporting" color="secondary">{scorePart}</Text>}
    </TightStack>
  );
}

const ACCEPTANCE_FORMS: Record<VulnerabilityAcceptanceState, Exclude<StatusForm, "badge">> = {
  pending: "progress",
  approved: "done",
  rejected: "plain",
  expired: "attention",
  lapsed: "plain",
};

export function AcceptanceStateText({ state }: { state: VulnerabilityAcceptanceState }) {
  useTranslation("security-operations");
  const form = ACCEPTANCE_FORMS[state];
  return form === "plain"
    ? <StatusMark form="plain" label={acceptanceStateLabels[state]} />
    : <StatusMark form={form} label={acceptanceStateLabels[state]} />;
}

const FALSE_POSITIVE_FORMS: Record<FalsePositiveProposalState, Exclude<StatusForm, "badge">> = {
  pending: "progress",
  confirmed: "plain",
  rejected: "plain",
};

export function FalsePositiveStateText({ state }: { state: FalsePositiveProposalState }) {
  useTranslation("security-operations");
  const form = FALSE_POSITIVE_FORMS[state];
  return form === "plain"
    ? <StatusMark form="plain" label={falsePositiveStateLabels[state]} />
    : <StatusMark form={form} label={falsePositiveStateLabels[state]} />;
}
