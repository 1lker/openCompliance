import { auditText } from "../i18n/audit-review";
import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { Facts, InlineRow, TightStack, TimelineEntry, type TimelineChange } from "../ui/layout";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { WrittenText } from "../ui/WrittenText";
import {
  DECISION_CATEGORY_LABELS,
  MANAGEMENT_REVIEW_INPUT_BY_KEY,
  MANAGEMENT_REVIEW_INPUTS,
  REVIEW_INPUT_STATUS_LABELS,
  SEVERITY_LABELS,
} from "./constants";
import {
  AuditStatusText,
  EffectivenessOutcomeText,
  FindingGradeText,
  NonconformityStatusText,
  ReviewStatusText,
} from "./StatusBadges";
import type {
  EffectivenessReview,
  InternalAudit,
  InternalAuditFinding,
  ManagementReview,
  ManagementReviewAttendee,
  ManagementReviewDecision,
  ManagementReviewInputItem,
  Nonconformity,
  NonconformityRevision,
} from "./types";

type FieldChange = TimelineChange;

type SnapshotFact = {
  key: string;
  label: string;
  value: ReactNode;
};

function Absent() {
  const { t: auditT } = useTranslation("audit-review");
  return <Text color="secondary">{auditT("none")}</Text>;
}

function norm(value: string | null | undefined): string {
  return (value ?? "").trim();
}

function sortedIdKey(ids: readonly string[]): string {
  return [...ids].sort().join(",");
}

function formatIdList(
  ids: readonly string[],
  labels: ReadonlyMap<string, string> | undefined,
  referenceKey: "controlReference" | "scopeReference" | "auditId" | "actionId",
): string {
  return ids.map((id) => labels?.get(id) ?? auditText(referenceKey, { id })).join(", ");
}

function formatActionCounts(total: number, open: number): string {
  if (total === 0) return auditText("none");
  const completed = Math.max(0, total - open);
  if (completed === 0) return auditText("actionsOpen", { count: total, total: formatCount(total), open: formatCount(open) });
  if (open === 0) return auditText("actionsDone", { count: total, total: formatCount(total), completed: formatCount(completed) });
  return auditText("actionTotals", { count: total, total: formatCount(total), open: formatCount(open), completed: formatCount(completed) });
}

function renderAuditorValue(entry: InternalAudit, showLinkage: boolean): ReactNode {
  const linkageLabel = showLinkage
    ? (entry.auditorMemberId ? auditText("workspaceMember") : auditText("external"))
    : null;
  if (entry.auditor) {
    const displayName = personName(entry.auditor);
    const parts = [
      entry.auditorName && entry.auditorName !== displayName ? entry.auditorName : null,
      entry.auditorAffiliation,
      linkageLabel,
    ].filter((part): part is string => Boolean(part));
    return <Person person={entry.auditor} secondary={parts} inline />;
  }
  const parts = [entry.auditorName, entry.auditorAffiliation, linkageLabel]
    .filter((part): part is string => Boolean(part));
  return <Text>{parts.join(" · ")}</Text>;
}

function formatAttendeesText(attendees: readonly ManagementReviewAttendee[], showLinkage = false): string {
  return attendees
    .map((a) => {
      const base = auditText("attendeeWithRole", { name: a.name, role: a.roleTitle });
      if (!showLinkage) return base;
      return auditText("attendeeLink", { attendee: base, linkage: a.memberId ? auditText("workspaceMember") : auditText("external") });
    })
    .join(", ");
}

function attendeesKey(attendees: readonly ManagementReviewAttendee[]): string {
  return attendees.map((a) => `${a.memberId ?? ""}|${a.name}|${a.roleTitle}`).join("\n");
}

function formatDecisionText(decision: ManagementReviewDecision): string {
  return auditText("decisionText", { category: DECISION_CATEGORY_LABELS[decision.category], summary: decision.summary });
}

function formatInputItem(item: ManagementReviewInputItem | undefined): string {
  if (!item || item.status === "pending") return REVIEW_INPUT_STATUS_LABELS.pending;
  if (item.status === "addressed") {
    return item.summary ? auditText("inputText", { status: REVIEW_INPUT_STATUS_LABELS.addressed, detail: item.summary }) : REVIEW_INPUT_STATUS_LABELS.addressed;
  }
  return item.notApplicableReason
    ? auditText("inputText", { status: REVIEW_INPUT_STATUS_LABELS.not_applicable, detail: item.notApplicableReason })
    : REVIEW_INPUT_STATUS_LABELS.not_applicable;
}

function noChangesText(showNoChange: boolean, hasUnseenFields: boolean): string | undefined {
  if (!showNoChange) return undefined;
  return hasUnseenFields ? auditText("noVisibleFieldChanges") : auditText("noFieldsChanged");
}

function FullRevisionFacts({ facts }: { facts: readonly SnapshotFact[] }) {
  const { t: auditT } = useTranslation("audit-review");
  return (
    <Facts placement="stack" aria-label={auditT("fullRevision")}>
      {facts.map((fact) => (
        <MetadataListItem key={fact.key} label={fact.label}>
          {fact.value}
        </MetadataListItem>
      ))}
    </Facts>
  );
}

function diffAuditRevisions(
  rev: InternalAudit,
  previous: InternalAudit | undefined,
  findings: readonly InternalAuditFinding[],
  formatFramework: (code: string) => string,
  controlLabels?: ReadonlyMap<string, string>,
  scopeEntryLabels?: ReadonlyMap<string, string>,
): FieldChange[] {
  const changes: FieldChange[] = [];
  const addedFindings = findings.filter((finding) => finding.auditRevision === rev.revision);

  if (previous) {
    if (rev.status !== previous.status) {
      changes.push({
        key: "status",
        label: auditText("status"),
        before: <AuditStatusText status={previous.status} />,
        after: <AuditStatusText status={rev.status} />,
      });
    }
    if (rev.title !== previous.title) {
      changes.push({ key: "title", label: auditText("title"), before: <Text>{previous.title}</Text>, after: <Text>{rev.title}</Text> });
    }
    if (rev.plannedDate !== previous.plannedDate) {
      changes.push({
        key: "plannedDate",
        label: auditText("plannedDate"),
        before: <DateText value={previous.plannedDate} />,
        after: <DateText value={rev.plannedDate} />,
      });
    }
    if ((rev.auditDate ?? null) !== (previous.auditDate ?? null)) {
      changes.push({
        key: "auditDate",
        label: auditText("auditDate"),
        before: previous.auditDate ? <DateText value={previous.auditDate} /> : <Absent />,
        after: rev.auditDate ? <DateText value={rev.auditDate} /> : <Absent />,
      });
    }
    const prevAuditor = `${previous.auditorName}|${previous.auditorAffiliation ?? ""}|${previous.auditorMemberId ?? ""}`;
    const nextAuditor = `${rev.auditorName}|${rev.auditorAffiliation ?? ""}|${rev.auditorMemberId ?? ""}`;
    if (prevAuditor !== nextAuditor) {
      const linkageChanged = Boolean(previous.auditorMemberId) !== Boolean(rev.auditorMemberId);
      changes.push({
        key: "auditor",
        label: auditText("auditor"),
        before: renderAuditorValue(previous, linkageChanged),
        after: renderAuditorValue(rev, linkageChanged),
      });
    }
    if (norm(rev.scope) !== norm(previous.scope)) {
      changes.push({
        key: "scope",
        label: auditText("scope"),
        isProse: true,
        before: <WrittenText>{previous.scope}</WrittenText>,
        after: <WrittenText>{rev.scope}</WrittenText>,
      });
    }
    if (norm(rev.criteria) !== norm(previous.criteria)) {
      changes.push({
        key: "criteria",
        label: auditText("criteria"),
        isProse: true,
        before: <WrittenText>{previous.criteria}</WrittenText>,
        after: <WrittenText>{rev.criteria}</WrittenText>,
      });
    }
    if (norm(rev.independenceNote) !== norm(previous.independenceNote)) {
      changes.push({
        key: "independenceNote",
        label: auditText("independenceNote"),
        isProse: true,
        before: <WrittenText>{previous.independenceNote}</WrittenText>,
        after: <WrittenText>{rev.independenceNote}</WrittenText>,
      });
    }
    if (norm(rev.independenceConflictReason) !== norm(previous.independenceConflictReason)) {
      changes.push({
        key: "independenceConflictReason",
        label: auditText("independenceConflictReason"),
        isProse: true,
        before: previous.independenceConflictReason ? <WrittenText>{previous.independenceConflictReason}</WrittenText> : <Absent />,
        after: rev.independenceConflictReason ? <WrittenText>{rev.independenceConflictReason}</WrittenText> : <Absent />,
      });
    }
    if (sortedIdKey(previous.independenceConflictControlIds) !== sortedIdKey(rev.independenceConflictControlIds)) {
      changes.push({
        key: "independenceConflictControlIds",
        label: auditText("independenceConflicts"),
        before: previous.independenceConflictControlIds.length > 0
          ? <Text>{formatIdList(previous.independenceConflictControlIds, controlLabels, "controlReference")}</Text>
          : <Absent />,
        after: rev.independenceConflictControlIds.length > 0
          ? <Text>{formatIdList(rev.independenceConflictControlIds, controlLabels, "controlReference")}</Text>
          : <Absent />,
      });
    }
    if (
      rev.auditedControlIds !== null
      && previous.auditedControlIds !== null
      && sortedIdKey(previous.auditedControlIds) !== sortedIdKey(rev.auditedControlIds)
    ) {
      changes.push({
        key: "auditedControlIds",
        label: auditText("auditedControls"),
        before: previous.auditedControlIds.length > 0
          ? <Text>{formatIdList(previous.auditedControlIds, controlLabels, "controlReference")}</Text>
          : <Absent />,
        after: rev.auditedControlIds.length > 0
          ? <Text>{formatIdList(rev.auditedControlIds, controlLabels, "controlReference")}</Text>
          : <Absent />,
      });
    }
    if (
      rev.scopeEntryIds !== null
      && previous.scopeEntryIds !== null
      && sortedIdKey(previous.scopeEntryIds) !== sortedIdKey(rev.scopeEntryIds)
    ) {
      changes.push({
        key: "scopeEntryIds",
        label: auditText("programScopeEntries"),
        before: previous.scopeEntryIds.length > 0
          ? <Text>{formatIdList(previous.scopeEntryIds, scopeEntryLabels, "scopeReference")}</Text>
          : <Absent />,
        after: rev.scopeEntryIds.length > 0
          ? <Text>{formatIdList(rev.scopeEntryIds, scopeEntryLabels, "scopeReference")}</Text>
          : <Absent />,
      });
    }
    const prevFrameworks = [...previous.frameworkCodes].sort().join(",");
    const nextFrameworks = [...rev.frameworkCodes].sort().join(",");
    if (prevFrameworks !== nextFrameworks) {
      changes.push({
        key: "frameworkCodes",
        label: auditText("frameworkReferences"),
        before: previous.frameworkCodes.length > 0 ? <Text>{previous.frameworkCodes.map(formatFramework).join(", ")}</Text> : <Absent />,
        after: rev.frameworkCodes.length > 0 ? <Text>{rev.frameworkCodes.map(formatFramework).join(", ")}</Text> : <Absent />,
      });
    }
    if (norm(rev.testingGuardrails) !== norm(previous.testingGuardrails)) {
      changes.push({
        key: "testingGuardrails",
        label: auditText("safeTestingBoundaries"),
        isProse: true,
        before: previous.testingGuardrails ? <WrittenText>{previous.testingGuardrails}</WrittenText> : <Absent />,
        after: rev.testingGuardrails ? <WrittenText>{rev.testingGuardrails}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.areasCovered) !== norm(previous.areasCovered)) {
      changes.push({
        key: "areasCovered",
        label: auditText("areasCovered"),
        isProse: true,
        before: previous.areasCovered ? <WrittenText>{previous.areasCovered}</WrittenText> : <Absent />,
        after: rev.areasCovered ? <WrittenText>{rev.areasCovered}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.evidenceReviewed) !== norm(previous.evidenceReviewed)) {
      changes.push({
        key: "evidenceReviewed",
        label: auditText("evidenceReviewed"),
        isProse: true,
        before: previous.evidenceReviewed ? <WrittenText>{previous.evidenceReviewed}</WrittenText> : <Absent />,
        after: rev.evidenceReviewed ? <WrittenText>{rev.evidenceReviewed}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.summary) !== norm(previous.summary)) {
      changes.push({
        key: "summary",
        label: auditText("summary"),
        isProse: true,
        before: previous.summary ? <WrittenText>{previous.summary}</WrittenText> : <Absent />,
        after: rev.summary ? <WrittenText>{rev.summary}</WrittenText> : <Absent />,
      });
    }
    if (rev.findingCount !== previous.findingCount && addedFindings.length === 0) {
      changes.push({
        key: "findingCount",
        label: auditText("findings"),
        before: <Text hasTabularNumbers>{formatCount(previous.findingCount)}</Text>,
        after: <Text hasTabularNumbers>{formatCount(rev.findingCount)}</Text>,
      });
    }
  }

  for (const finding of addedFindings) {
    changes.push({
      key: `finding:${finding.id}`,
      label: auditText("findingRecorded"),
      after: (
        <InlineRow>
          <Text>{finding.title}</Text>
          <FindingGradeText grade={finding.grade} />
        </InlineRow>
      ),
    });
  }

  return changes;
}

/** The sign of a revision: the record was finished in it, it is the first one, or it changed something. */
function revisionSign(revision: number, isFinished: boolean) {
  if (isFinished) return { icon: "oc:statusOn", tone: "success" } as const;
  return { icon: revision === 1 ? "oc:add" : "oc:draft" } as const;
}

export function InternalAuditRevisionItem({
  rev,
  previous,
  findings,
  formatFramework,
  controlLabels,
  scopeEntryLabels,
}: {
  rev: InternalAudit;
  previous: InternalAudit | undefined;
  findings: readonly InternalAuditFinding[];
  formatFramework: (code: string) => string;
  controlLabels?: ReadonlyMap<string, string>;
  scopeEntryLabels?: ReadonlyMap<string, string>;
}) {
  const { t: auditT } = useTranslation("audit-review");
  const changes = diffAuditRevisions(rev, previous, findings, formatFramework, controlLabels, scopeEntryLabels);
  const hasUnseenFields = previous !== undefined && (
    rev.auditedControlIds === null
    || previous.auditedControlIds === null
    || rev.scopeEntryIds === null
    || previous.scopeEntryIds === null
  );
  const snapshot: SnapshotFact[] = [
    { key: "status", label: auditT("status"), value: <AuditStatusText status={rev.status} /> },
    { key: "title", label: auditT("title"), value: <Text>{rev.title}</Text> },
    {
      key: "auditor",
      label: auditT("auditor"),
      value: renderAuditorValue(rev, false),
    },
    { key: "plannedDate", label: auditT("plannedDate"), value: <DateText value={rev.plannedDate} /> },
    ...(rev.auditDate ? [{ key: "auditDate", label: auditT("auditDate"), value: <DateText value={rev.auditDate} /> }] : []),
    { key: "scope", label: auditT("scope"), value: <WrittenText>{rev.scope}</WrittenText> },
    { key: "criteria", label: auditT("criteria"), value: <WrittenText>{rev.criteria}</WrittenText> },
    { key: "independenceNote", label: auditT("independenceNote"), value: <WrittenText>{rev.independenceNote}</WrittenText> },
    ...(rev.independenceConflictReason
      ? [{ key: "independenceConflictReason", label: auditT("independenceConflictReason"), value: <WrittenText>{rev.independenceConflictReason}</WrittenText> }]
      : []),
    ...(rev.testingGuardrails
      ? [{ key: "testingGuardrails", label: auditT("safeTestingBoundaries"), value: <WrittenText>{rev.testingGuardrails}</WrittenText> }]
      : []),
    ...(rev.frameworkCodes.length > 0
      ? [{ key: "frameworks", label: auditT("frameworkReferences"), value: <Text>{rev.frameworkCodes.map(formatFramework).join(", ")}</Text> }]
      : []),
    ...(rev.auditedControlIds && rev.auditedControlIds.length > 0
      ? [{ key: "auditedControls", label: auditT("auditedControls"), value: <Text>{formatIdList(rev.auditedControlIds, controlLabels, "controlReference")}</Text> }]
      : []),
    ...(rev.scopeEntryIds && rev.scopeEntryIds.length > 0
      ? [{ key: "scopeEntries", label: auditT("programScopeEntries"), value: <Text>{formatIdList(rev.scopeEntryIds, scopeEntryLabels, "scopeReference")}</Text> }]
      : []),
    ...(rev.areasCovered ? [{ key: "areas", label: auditT("areasCovered"), value: <WrittenText>{rev.areasCovered}</WrittenText> }] : []),
    ...(rev.evidenceReviewed ? [{ key: "evidence", label: auditT("evidenceReviewed"), value: <WrittenText>{rev.evidenceReviewed}</WrittenText> }] : []),
    ...(rev.summary ? [{ key: "summary", label: auditT("summary"), value: <WrittenText>{rev.summary}</WrittenText> }] : []),
  ];

  return (
    <TimelineEntry
      {...revisionSign(rev.revision, rev.status === "completed" && previous?.status !== "completed")}
      title={auditT("revisionNumber", { revision: formatCount(rev.revision) })}
      status={<AuditStatusText status={rev.status} />}
      at={<DateText value={rev.revisedAt} withTime />}
      by={[
        rev.revision === 1 && auditT("created"),
        rev.revisedBy ? personName(rev.revisedBy) : auditT("recorded"),
      ]}
      changes={rev.revision > 1 ? changes : undefined}
      noChanges={rev.revision > 1 ? noChangesText(previous !== undefined, hasUnseenFields) : undefined}
      revision={rev.revision}
      full={<FullRevisionFacts facts={snapshot} />}
    />
  );
}

function diffReviewRevisions(
  rev: ManagementReview,
  previous: ManagementReview | undefined,
  auditLabels?: ReadonlyMap<string, string>,
  nonconformityLabels?: ReadonlyMap<string, string>,
): FieldChange[] {
  if (!previous) return [];
  const changes: FieldChange[] = [];

  if (rev.status !== previous.status) {
    changes.push({
      key: "status",
      label: auditText("status"),
      before: <ReviewStatusText status={previous.status} />,
      after: <ReviewStatusText status={rev.status} />,
    });
  }
  if (rev.title !== previous.title) {
    changes.push({ key: "title", label: auditText("title"), before: <Text>{previous.title}</Text>, after: <Text>{rev.title}</Text> });
  }
  if (rev.reviewDate !== previous.reviewDate) {
    changes.push({
      key: "reviewDate",
      label: auditText("meetingDate"),
      before: <DateText value={previous.reviewDate} />,
      after: <DateText value={rev.reviewDate} />,
    });
  }
  if (norm(rev.summary) !== norm(previous.summary)) {
    changes.push({
      key: "summary",
      label: auditText("summary"),
      isProse: true,
      before: previous.summary ? <WrittenText>{previous.summary}</WrittenText> : <Absent />,
      after: rev.summary ? <WrittenText>{rev.summary}</WrittenText> : <Absent />,
    });
  }
  if (attendeesKey(previous.attendees) !== attendeesKey(rev.attendees)) {
    const prevPlain = formatAttendeesText(previous.attendees);
    const nextPlain = formatAttendeesText(rev.attendees);
    const showLinkage = prevPlain === nextPlain;
    const prevAttendees = showLinkage ? formatAttendeesText(previous.attendees, true) : prevPlain;
    const nextAttendees = showLinkage ? formatAttendeesText(rev.attendees, true) : nextPlain;
    changes.push({
      key: "attendees",
      label: auditText("attendees"),
      before: prevAttendees ? <Text>{prevAttendees}</Text> : <Absent />,
      after: nextAttendees ? <Text>{nextAttendees}</Text> : <Absent />,
    });
  }

  const prevInputs = new Map(previous.inputs.map((item) => [item.key, item]));
  const nextInputs = new Map(rev.inputs.map((item) => [item.key, item]));
  for (const canonical of MANAGEMENT_REVIEW_INPUTS) {
    const beforeText = formatInputItem(prevInputs.get(canonical.key));
    const afterText = formatInputItem(nextInputs.get(canonical.key));
    if (beforeText !== afterText) {
      changes.push({
        key: `input:${canonical.key}`,
        label: canonical.topic,
        isProse: true,
        before: <WrittenText>{beforeText}</WrittenText>,
        after: <WrittenText>{afterText}</WrittenText>,
      });
    }
  }

  const prevDecisions = previous.decisions.map(formatDecisionText).join("\n");
  const nextDecisions = rev.decisions.map(formatDecisionText).join("\n");
  if (prevDecisions !== nextDecisions) {
    changes.push({
      key: "decisions",
      label: auditText("decisions"),
      isProse: true,
      before: prevDecisions ? <WrittenText>{prevDecisions}</WrittenText> : <Absent />,
      after: nextDecisions ? <WrittenText>{nextDecisions}</WrittenText> : <Absent />,
    });
  }

  if (
    rev.actionsCount !== null
    && previous.actionsCount !== null
    && rev.openActionsCount !== null
    && previous.openActionsCount !== null
    && (rev.actionsCount !== previous.actionsCount || rev.openActionsCount !== previous.openActionsCount)
  ) {
    changes.push({
      key: "actions",
      label: auditText("assignedActions"),
      before: previous.actionsCount > 0
        ? <Text hasTabularNumbers>{formatActionCounts(previous.actionsCount, previous.openActionsCount)}</Text>
        : <Absent />,
      after: rev.actionsCount > 0
        ? <Text hasTabularNumbers>{formatActionCounts(rev.actionsCount, rev.openActionsCount)}</Text>
        : <Absent />,
    });
  }

  if (
    rev.internalAuditIds !== null
    && previous.internalAuditIds !== null
    && sortedIdKey(previous.internalAuditIds) !== sortedIdKey(rev.internalAuditIds)
  ) {
    changes.push({
      key: "internalAuditIds",
      label: auditText("linkedInternalAudits"),
      before: previous.internalAuditIds.length > 0
        ? <Text>{formatIdList(previous.internalAuditIds, auditLabels, "auditId")}</Text>
        : <Absent />,
      after: rev.internalAuditIds.length > 0
        ? <Text>{formatIdList(rev.internalAuditIds, auditLabels, "auditId")}</Text>
        : <Absent />,
    });
  }

  if (
    rev.nonconformityIds !== null
    && previous.nonconformityIds !== null
    && sortedIdKey(previous.nonconformityIds) !== sortedIdKey(rev.nonconformityIds)
  ) {
    changes.push({
      key: "nonconformityIds",
      label: auditText("linkedCorrectiveActions"),
      before: previous.nonconformityIds.length > 0
        ? <Text>{formatIdList(previous.nonconformityIds, nonconformityLabels, "actionId")}</Text>
        : <Absent />,
      after: rev.nonconformityIds.length > 0
        ? <Text>{formatIdList(rev.nonconformityIds, nonconformityLabels, "actionId")}</Text>
        : <Absent />,
    });
  }

  return changes;
}

export function ManagementReviewRevisionItem({
  rev,
  previous,
  auditLabels,
  nonconformityLabels,
  isScopedView = false,
}: {
  rev: ManagementReview;
  previous: ManagementReview | undefined;
  auditLabels?: ReadonlyMap<string, string>;
  nonconformityLabels?: ReadonlyMap<string, string>;
  isScopedView?: boolean;
}) {
  const { t: auditT } = useTranslation("audit-review");
  const changes = diffReviewRevisions(rev, previous, auditLabels, nonconformityLabels);
  const hasUnseenFields = previous !== undefined && (
    isScopedView
    || rev.actionsCount === null
    || previous.actionsCount === null
    || rev.openActionsCount === null
    || previous.openActionsCount === null
    || rev.internalAuditIds === null
    || previous.internalAuditIds === null
    || rev.nonconformityIds === null
    || previous.nonconformityIds === null
  );
  const coveredCount = rev.addressedCount + rev.notApplicableCount;
  const snapshot: SnapshotFact[] = [
    { key: "status", label: auditT("status"), value: <ReviewStatusText status={rev.status} /> },
    { key: "title", label: auditT("title"), value: <Text>{rev.title}</Text> },
    { key: "reviewDate", label: auditT("meetingDate"), value: <DateText value={rev.reviewDate} /> },
    {
      key: "inputs",
      label: auditT("topicsCovered"),
      value: <Text hasTabularNumbers>{auditT("topicRatio", { covered: formatCount(coveredCount), total: formatCount(MANAGEMENT_REVIEW_INPUTS.length) })}</Text>,
    },
    ...(rev.attendees.length > 0
      ? [{ key: "attendees", label: auditT("attendees"), value: <Text>{formatAttendeesText(rev.attendees)}</Text> }]
      : []),
    ...(rev.decisions.length > 0
      ? [{ key: "decisions", label: auditT("decisions"), value: <WrittenText>{rev.decisions.map(formatDecisionText).join("\n")}</WrittenText> }]
      : []),
    ...(rev.actionsCount !== null && rev.openActionsCount !== null && rev.actionsCount > 0
      ? [{
          key: "actions",
          label: auditT("assignedActions"),
          value: <Text hasTabularNumbers>{formatActionCounts(rev.actionsCount, rev.openActionsCount)}</Text>,
        }]
      : []),
    ...(rev.internalAuditIds && rev.internalAuditIds.length > 0
      ? [{ key: "internalAudits", label: auditT("linkedInternalAudits"), value: <Text>{formatIdList(rev.internalAuditIds, auditLabels, "auditId")}</Text> }]
      : []),
    ...(rev.nonconformityIds && rev.nonconformityIds.length > 0
      ? [{ key: "nonconformities", label: auditT("linkedCorrectiveActions"), value: <Text>{formatIdList(rev.nonconformityIds, nonconformityLabels, "actionId")}</Text> }]
      : []),
    ...(rev.summary ? [{ key: "summary", label: auditT("summary"), value: <WrittenText>{rev.summary}</WrittenText> }] : []),
    ...rev.inputs
      .filter((item) => item.status !== "pending")
      .map((item) => ({
        key: `snap-input:${item.key}`,
        label: MANAGEMENT_REVIEW_INPUT_BY_KEY[item.key]?.topic ?? item.key,
        value: <WrittenText>{formatInputItem(item)}</WrittenText>,
      })),
  ];

  return (
    <TimelineEntry
      {...revisionSign(rev.revision, rev.status === "completed" && previous?.status !== "completed")}
      title={auditT("revisionNumber", { revision: formatCount(rev.revision) })}
      status={<ReviewStatusText status={rev.status} />}
      at={<DateText value={rev.revisedAt} withTime />}
      by={[
        rev.revision === 1 && auditT("created"),
        rev.revisedBy ? personName(rev.revisedBy) : auditT("recorded"),
      ]}
      changes={rev.revision > 1 ? changes : undefined}
      noChanges={rev.revision > 1 ? noChangesText(previous !== undefined, hasUnseenFields) : undefined}
      revision={rev.revision}
      full={<FullRevisionFacts facts={snapshot} />}
    >
      <Text as="p" color="secondary">
        {auditT("topicsCoveredCount", { covered: formatCount(coveredCount), total: formatCount(MANAGEMENT_REVIEW_INPUTS.length) })}
      </Text>
    </TimelineEntry>
  );
}

function diffNonconformityRevisions(
  rev: Nonconformity,
  previous: Nonconformity | undefined,
  effectivenessReviews: readonly EffectivenessReview[],
): FieldChange[] {
  const changes: FieldChange[] = [];
  const addedReviews = effectivenessReviews.filter((entry) => entry.nonconformityRevision === rev.revision);

  if (previous) {
    if (rev.status !== previous.status) {
      changes.push({
        key: "status",
        label: translate("status"),
        before: <NonconformityStatusText status={previous.status} />,
        after: <NonconformityStatusText status={rev.status} />,
      });
    }
    if (rev.title !== previous.title) {
      changes.push({ key: "title", label: translate("title"), before: <Text>{previous.title}</Text>, after: <Text>{rev.title}</Text> });
    }
    if (rev.severity !== previous.severity) {
      changes.push({
        key: "severity",
        label: translate("severity"),
        before: <Text>{SEVERITY_LABELS[previous.severity]}</Text>,
        after: <Text>{SEVERITY_LABELS[rev.severity]}</Text>,
      });
    }
    if (rev.ownerMemberId !== previous.ownerMemberId) {
      changes.push({
        key: "owner",
        label: translate("owner"),
        before: <Person person={previous.owner} inline />,
        after: <Person person={rev.owner} inline />,
      });
    }
    if (rev.dueOn !== previous.dueOn) {
      changes.push({
        key: "dueOn",
        label: translate("dueDate"),
        before: <DateText value={previous.dueOn} />,
        after: <DateText value={rev.dueOn} />,
      });
    }
    if (norm(rev.dueReason) !== norm(previous.dueReason)) {
      changes.push({
        key: "dueReason",
        label: translate("dueDateNote"),
        isProse: true,
        before: previous.dueReason ? <WrittenText>{previous.dueReason}</WrittenText> : <Absent />,
        after: rev.dueReason ? <WrittenText>{rev.dueReason}</WrittenText> : <Absent />,
      });
    }
    if ((rev.controlId ?? null) !== (previous.controlId ?? null)) {
      changes.push({
        key: "control",
        label: translate("relatedControl"),
        before: previous.controlId ? <Text>{previous.controlTitle ?? translate("controlReference", { controlId: previous.controlId })}</Text> : <Absent />,
        after: rev.controlId ? <Text>{rev.controlTitle ?? translate("controlReference", { controlId: rev.controlId })}</Text> : <Absent />,
      });
    }
    if (norm(rev.description) !== norm(previous.description)) {
      changes.push({
        key: "description",
        label: translate("description"),
        isProse: true,
        before: <WrittenText>{previous.description}</WrittenText>,
        after: <WrittenText>{rev.description}</WrittenText>,
      });
    }
    if (norm(rev.correction) !== norm(previous.correction)) {
      changes.push({
        key: "correction",
        label: translate("immediateCorrection"),
        isProse: true,
        before: previous.correction ? <WrittenText>{previous.correction}</WrittenText> : <Absent />,
        after: rev.correction ? <WrittenText>{rev.correction}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.rootCause) !== norm(previous.rootCause)) {
      changes.push({
        key: "rootCause",
        label: translate("rootCause"),
        isProse: true,
        before: previous.rootCause ? <WrittenText>{previous.rootCause}</WrittenText> : <Absent />,
        after: rev.rootCause ? <WrittenText>{rev.rootCause}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.correctiveAction) !== norm(previous.correctiveAction)) {
      changes.push({
        key: "correctiveAction",
        label: translate("correctiveAction"),
        isProse: true,
        before: previous.correctiveAction ? <WrittenText>{previous.correctiveAction}</WrittenText> : <Absent />,
        after: rev.correctiveAction ? <WrittenText>{rev.correctiveAction}</WrittenText> : <Absent />,
      });
    }
    if (
      rev.effectivenessReviewsCount !== null
      && previous.effectivenessReviewsCount !== null
      && rev.effectivenessReviewsCount !== previous.effectivenessReviewsCount
      && addedReviews.length === 0
    ) {
      changes.push({
        key: "effectivenessReviewsCount",
        label: translate("effectivenessReviews"),
        before: <Text hasTabularNumbers>{formatCount(previous.effectivenessReviewsCount)}</Text>,
        after: <Text hasTabularNumbers>{formatCount(rev.effectivenessReviewsCount)}</Text>,
      });
    }
  }

  for (const review of addedReviews) {
    changes.push({
      key: `effectiveness:${review.id}`,
      label: translate("effectivenessReview"),
      after: (
        <TightStack>
          <EffectivenessOutcomeText outcome={review.outcome} />
          <WrittenText>{review.notes}</WrittenText>
        </TightStack>
      ),
    });
  }

  return changes;
}

export function NonconformityRevisionItem({
  rev,
  previous,
  effectivenessReviews,
}: {
  rev: NonconformityRevision;
  previous: Nonconformity | undefined;
  effectivenessReviews: readonly EffectivenessReview[];
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const changes = diffNonconformityRevisions(rev, previous, effectivenessReviews);
  const snapshot: SnapshotFact[] = [
    { key: "status", label: t("status"), value: <NonconformityStatusText status={rev.status} /> },
    { key: "title", label: t("title"), value: <Text>{rev.title}</Text> },
    { key: "severity", label: t("severity"), value: <Text>{SEVERITY_LABELS[rev.severity]}</Text> },
    { key: "owner", label: t("owner"), value: <Person person={rev.owner} inline /> },
    { key: "dueOn", label: t("dueDate"), value: <DateText value={rev.dueOn} /> },
    ...(rev.controlId
      ? [{ key: "control", label: t("relatedControl"), value: <Text>{rev.controlTitle ?? t("controlReference", { controlId: rev.controlId })}</Text> }]
      : []),
    { key: "description", label: t("description"), value: <WrittenText>{rev.description}</WrittenText> },
    ...(rev.correction ? [{ key: "correction", label: t("immediateCorrection"), value: <WrittenText>{rev.correction}</WrittenText> }] : []),
    ...(rev.rootCause ? [{ key: "rootCause", label: t("rootCause"), value: <WrittenText>{rev.rootCause}</WrittenText> }] : []),
    ...(rev.correctiveAction ? [{ key: "correctiveAction", label: t("correctiveAction"), value: <WrittenText>{rev.correctiveAction}</WrittenText> }] : []),
    ...(rev.dueReason ? [{ key: "dueReason", label: t("dueDateNote"), value: <WrittenText>{rev.dueReason}</WrittenText> }] : []),
  ];

  return (
    <TimelineEntry
      {...revisionSign(rev.revision, rev.status === "closed" && previous?.status !== "closed")}
      title={t("revisionNumberLabel", { revision: formatCount(rev.revision) })}
      status={<NonconformityStatusText status={rev.status} />}
      at={<DateText value={rev.revisedAt} withTime />}
      by={[
        rev.revision === 1 && t("created"),
        rev.handover && t("handedOver"),
        rev.revisedBy ? personName(rev.revisedBy) : t("recorded"),
      ]}
      changes={rev.revision > 1 ? changes : undefined}
      noChanges={rev.revision > 1 ? noChangesText(previous !== undefined, false) : undefined}
      revision={rev.revision}
      full={<FullRevisionFacts facts={snapshot} />}
    >
      {rev.handover && <WrittenText as="p">{rev.handover.reason}</WrittenText>}
      <Text as="p" color="secondary">
        <Trans ns="incidents-actions-registers" i18nKey="dueDateText" components={{ date: <DateText value={rev.dueOn} /> }} />
      </Text>
    </TimelineEntry>
  );
}
