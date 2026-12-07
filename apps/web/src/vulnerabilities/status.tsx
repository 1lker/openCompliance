import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import { DueText } from "../ui/status/DueText";
import { StatusMark, type StatusForm } from "../ui/status/StatusMark";
import {
  acceptanceStateLabels,
  falsePositiveStateLabels,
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
  accepted: "done",
  false_positive: "plain",
};

/** Vulnerability lifecycle state rendered via DESIGN.md 2.1–2.3 forms (never a Badge). */
export function VulnerabilityStatusText({ status }: { status: VulnerabilityStatus }) {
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
  const detail = everClosedLate && timeliness !== "late" ? "Previously closed late" : undefined;
  switch (timeliness) {
    case "within_deadline":
      return <StatusMark form="plain" icon="clock" label={timelinessLabels.within_deadline} detail={detail} />;
    case "due_soon":
      return <StatusMark form="plain" icon="clock" label={timelinessLabels.due_soon} detail={detail} />;
    case "open_past_due":
      return <StatusMark form="attention" label={timelinessLabels.open_past_due} detail={detail} />;
    case "on_time":
      return <StatusMark form="done" label={timelinessLabels.on_time} detail={detail} />;
    case "late":
      return <StatusMark form="attention" label={timelinessLabels.late} />;
    case "accepted":
      return <StatusMark form="done" label={timelinessLabels.accepted} detail={detail} />;
    case "false_positive":
      return <StatusMark form="plain" label={timelinessLabels.false_positive} detail={detail} />;
  }
}

/**
 * Policy deadline cell showing the immutable due date paired with its server-computed time state
 * or permanent on-time/late closure record.
 */
export function VulnerabilityDueCell({ vulnerability }: { vulnerability: Vulnerability }) {
  if (vulnerability.status === "fixed") {
    const isLate = vulnerability.closedTimeliness === "late" || vulnerability.timeliness === "late" || vulnerability.everClosedLate;
    return isLate
      ? <StatusMark form="attention" label="Late" detail={<>due <DateText value={vulnerability.dueDate} /></>} />
      : <StatusMark form="done" label="On time" detail={<>due <DateText value={vulnerability.dueDate} /></>} />;
  }
  if (vulnerability.status === "accepted") {
    const expiresOn = vulnerability.acceptance?.expiresOn ?? null;
    return (
      <VStack gap={0.5}>
        <DueText date={expiresOn} state={expiresOn ? "expiring" : "none"} noDateText="Accepted" />
        <Text type="supporting" color="secondary">
          Due <DateText value={vulnerability.dueDate} />
        </Text>
      </VStack>
    );
  }
  if (vulnerability.status === "false_positive") {
    return (
      <Text type="body" color="secondary">
        Due <DateText value={vulnerability.dueDate} />
      </Text>
    );
  }
  const timeState = vulnerability.timeliness === "open_past_due"
    ? "overdue"
    : vulnerability.timeliness === "due_soon"
      ? "due_soon"
      : "none";
  return (
    <VStack gap={0.5}>
      <DueText date={vulnerability.dueDate} state={timeState} prefix={timeState === "none" ? "Due" : undefined} />
      {vulnerability.everClosedLate && (
        <Text type="supporting" color="secondary">Previously closed late</Text>
      )}
    </VStack>
  );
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
  const scorePart = vulnerability.cvssScore !== null
    ? `${vulnerability.cvssScore.toFixed(1)} ${severityScaleLabels[vulnerability.severityScale]}`
    : showScale
      ? severityScaleLabels[vulnerability.severityScale]
      : null;
  return (
    <VStack gap={0.5}>
      <Text type="body">{severityLabels[vulnerability.severity]}</Text>
      {scorePart && <Text type="supporting" color="secondary">{scorePart}</Text>}
    </VStack>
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
  const form = FALSE_POSITIVE_FORMS[state];
  return form === "plain"
    ? <StatusMark form="plain" label={falsePositiveStateLabels[state]} />
    : <StatusMark form={form} label={falsePositiveStateLabels[state]} />;
}
