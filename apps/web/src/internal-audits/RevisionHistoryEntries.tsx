import { Collapsible } from "@astryxdesign/core/Collapsible";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFact, InlineFacts, InlineRow, TightStack } from "../ui/layout";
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
} from "./types";

type FieldChange = {
  key: string;
  label: string;
  before?: ReactNode;
  after: ReactNode;
};

type SnapshotFact = {
  key: string;
  label: string;
  value: ReactNode;
};

function Absent() {
  return <Text color="secondary">None</Text>;
}

function norm(value: string | null | undefined): string {
  return (value ?? "").trim();
}

function formatAttendeesText(attendees: readonly ManagementReviewAttendee[]): string {
  return attendees.map((a) => `${a.name} (${a.roleTitle})`).join(", ");
}

function formatDecisionText(decision: ManagementReviewDecision): string {
  return `${DECISION_CATEGORY_LABELS[decision.category]}: ${decision.summary}`;
}

function formatInputItem(item: ManagementReviewInputItem | undefined): string {
  if (!item || item.status === "pending") return REVIEW_INPUT_STATUS_LABELS.pending;
  if (item.status === "addressed") {
    return item.summary ? `${REVIEW_INPUT_STATUS_LABELS.addressed} — ${item.summary}` : REVIEW_INPUT_STATUS_LABELS.addressed;
  }
  return item.notApplicableReason
    ? `${REVIEW_INPUT_STATUS_LABELS.not_applicable} — ${item.notApplicableReason}`
    : REVIEW_INPUT_STATUS_LABELS.not_applicable;
}

function RevisionChanges({ changes, showNoChange }: { changes: readonly FieldChange[]; showNoChange: boolean }) {
  if (changes.length === 0) {
    return showNoChange ? <Text color="secondary">No fields changed.</Text> : null;
  }
  return (
    <Facts placement="stack" aria-label="Changed fields">
      {changes.map((change) => (
        <MetadataListItem key={change.key} label={change.label}>
          {change.before !== undefined ? (
            <TightStack>
              <InlineRow wrap="nowrap" fill="end" vAlign="start">
                <Text type="supporting" color="secondary">Was</Text>
                {change.before}
              </InlineRow>
              <InlineRow wrap="nowrap" fill="end" vAlign="start">
                <Text type="supporting" color="secondary">Now</Text>
                {change.after}
              </InlineRow>
            </TightStack>
          ) : (
            change.after
          )}
        </MetadataListItem>
      ))}
    </Facts>
  );
}

function FullRevisionCollapsible({ facts }: { facts: readonly SnapshotFact[] }) {
  return (
    <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision</Text>}>
      <Facts placement="stack" aria-label="Full revision">
        {facts.map((fact) => (
          <MetadataListItem key={fact.key} label={fact.label}>
            {fact.value}
          </MetadataListItem>
        ))}
      </Facts>
    </Collapsible>
  );
}

function diffAuditRevisions(
  rev: InternalAudit,
  previous: InternalAudit | undefined,
  findings: readonly InternalAuditFinding[],
  formatFramework: (code: string) => string,
): FieldChange[] {
  const changes: FieldChange[] = [];
  const addedFindings = findings.filter((finding) => finding.auditRevision === rev.revision);

  if (previous) {
    if (rev.status !== previous.status) {
      changes.push({
        key: "status",
        label: "Status",
        before: <AuditStatusText status={previous.status} />,
        after: <AuditStatusText status={rev.status} />,
      });
    }
    if (rev.title !== previous.title) {
      changes.push({ key: "title", label: "Title", before: <Text>{previous.title}</Text>, after: <Text>{rev.title}</Text> });
    }
    if (rev.plannedDate !== previous.plannedDate) {
      changes.push({
        key: "plannedDate",
        label: "Planned date",
        before: <DateText value={previous.plannedDate} />,
        after: <DateText value={rev.plannedDate} />,
      });
    }
    if ((rev.auditDate ?? null) !== (previous.auditDate ?? null)) {
      changes.push({
        key: "auditDate",
        label: "Audit date",
        before: previous.auditDate ? <DateText value={previous.auditDate} /> : <Absent />,
        after: rev.auditDate ? <DateText value={rev.auditDate} /> : <Absent />,
      });
    }
    const prevAuditor = `${previous.auditorName}|${previous.auditorAffiliation ?? ""}|${previous.auditorMemberId ?? ""}`;
    const nextAuditor = `${rev.auditorName}|${rev.auditorAffiliation ?? ""}|${rev.auditorMemberId ?? ""}`;
    if (prevAuditor !== nextAuditor) {
      changes.push({
        key: "auditor",
        label: "Auditor",
        before: previous.auditor ? <Person person={previous.auditor} inline /> : <Text>{previous.auditorName}</Text>,
        after: rev.auditor ? <Person person={rev.auditor} inline /> : <Text>{rev.auditorName}</Text>,
      });
    }
    if (norm(rev.scope) !== norm(previous.scope)) {
      changes.push({
        key: "scope",
        label: "Scope",
        before: <WrittenText>{previous.scope}</WrittenText>,
        after: <WrittenText>{rev.scope}</WrittenText>,
      });
    }
    if (norm(rev.criteria) !== norm(previous.criteria)) {
      changes.push({
        key: "criteria",
        label: "Criteria",
        before: <WrittenText>{previous.criteria}</WrittenText>,
        after: <WrittenText>{rev.criteria}</WrittenText>,
      });
    }
    if (norm(rev.independenceNote) !== norm(previous.independenceNote)) {
      changes.push({
        key: "independenceNote",
        label: "Independence note",
        before: <WrittenText>{previous.independenceNote}</WrittenText>,
        after: <WrittenText>{rev.independenceNote}</WrittenText>,
      });
    }
    const prevFrameworks = [...previous.frameworkCodes].sort().join(",");
    const nextFrameworks = [...rev.frameworkCodes].sort().join(",");
    if (prevFrameworks !== nextFrameworks) {
      changes.push({
        key: "frameworkCodes",
        label: "Framework references",
        before: previous.frameworkCodes.length > 0 ? <Text>{previous.frameworkCodes.map(formatFramework).join(", ")}</Text> : <Absent />,
        after: rev.frameworkCodes.length > 0 ? <Text>{rev.frameworkCodes.map(formatFramework).join(", ")}</Text> : <Absent />,
      });
    }
    if (norm(rev.testingGuardrails) !== norm(previous.testingGuardrails)) {
      changes.push({
        key: "testingGuardrails",
        label: "Safe testing boundaries",
        before: previous.testingGuardrails ? <WrittenText>{previous.testingGuardrails}</WrittenText> : <Absent />,
        after: rev.testingGuardrails ? <WrittenText>{rev.testingGuardrails}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.areasCovered) !== norm(previous.areasCovered)) {
      changes.push({
        key: "areasCovered",
        label: "Areas covered",
        before: previous.areasCovered ? <WrittenText>{previous.areasCovered}</WrittenText> : <Absent />,
        after: rev.areasCovered ? <WrittenText>{rev.areasCovered}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.evidenceReviewed) !== norm(previous.evidenceReviewed)) {
      changes.push({
        key: "evidenceReviewed",
        label: "Evidence reviewed",
        before: previous.evidenceReviewed ? <WrittenText>{previous.evidenceReviewed}</WrittenText> : <Absent />,
        after: rev.evidenceReviewed ? <WrittenText>{rev.evidenceReviewed}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.summary) !== norm(previous.summary)) {
      changes.push({
        key: "summary",
        label: "Summary",
        before: previous.summary ? <WrittenText>{previous.summary}</WrittenText> : <Absent />,
        after: rev.summary ? <WrittenText>{rev.summary}</WrittenText> : <Absent />,
      });
    }
    if (rev.findingCount !== previous.findingCount && addedFindings.length === 0) {
      changes.push({
        key: "findingCount",
        label: "Findings",
        before: <Text hasTabularNumbers>{previous.findingCount}</Text>,
        after: <Text hasTabularNumbers>{rev.findingCount}</Text>,
      });
    }
  }

  for (const finding of addedFindings) {
    changes.push({
      key: `finding:${finding.id}`,
      label: "Finding recorded",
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

export function InternalAuditRevisionItem({
  rev,
  previous,
  findings,
  formatFramework,
}: {
  rev: InternalAudit;
  previous: InternalAudit | undefined;
  findings: readonly InternalAuditFinding[];
  formatFramework: (code: string) => string;
}) {
  const changes = diffAuditRevisions(rev, previous, findings, formatFramework);
  const snapshot: SnapshotFact[] = [
    { key: "status", label: "Status", value: <AuditStatusText status={rev.status} /> },
    { key: "title", label: "Title", value: <Text>{rev.title}</Text> },
    {
      key: "auditor",
      label: "Auditor",
      value: rev.auditor
        ? <Person person={rev.auditor} secondary={rev.auditorAffiliation ?? undefined} inline />
        : <Text>{rev.auditorName}{rev.auditorAffiliation ? ` · ${rev.auditorAffiliation}` : ""}</Text>,
    },
    { key: "plannedDate", label: "Planned date", value: <DateText value={rev.plannedDate} /> },
    ...(rev.auditDate ? [{ key: "auditDate", label: "Audit date", value: <DateText value={rev.auditDate} /> }] : []),
    { key: "scope", label: "Scope", value: <WrittenText>{rev.scope}</WrittenText> },
    { key: "criteria", label: "Criteria", value: <WrittenText>{rev.criteria}</WrittenText> },
    { key: "independenceNote", label: "Independence note", value: <WrittenText>{rev.independenceNote}</WrittenText> },
    ...(rev.frameworkCodes.length > 0
      ? [{ key: "frameworks", label: "Framework references", value: <Text>{rev.frameworkCodes.map(formatFramework).join(", ")}</Text> }]
      : []),
    ...(rev.areasCovered ? [{ key: "areas", label: "Areas covered", value: <WrittenText>{rev.areasCovered}</WrittenText> }] : []),
    ...(rev.evidenceReviewed ? [{ key: "evidence", label: "Evidence reviewed", value: <WrittenText>{rev.evidenceReviewed}</WrittenText> }] : []),
    ...(rev.summary ? [{ key: "summary", label: "Summary", value: <WrittenText>{rev.summary}</WrittenText> }] : []),
  ];

  return (
    <ListItem
      label={(
        <InlineRow>
          <Text type="label">Revision {rev.revision}</Text>
          <AuditStatusText status={rev.status} />
          {rev.revision === 1 && <Text type="supporting" color="secondary">Created</Text>}
        </InlineRow>
      )}
      description={(
        <ContentStack>
          <InlineFacts>
            <InlineFact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</InlineFact>
            <InlineFact><DateText value={rev.revisedAt} withTime /></InlineFact>
          </InlineFacts>
          {rev.revision > 1 && (
            <RevisionChanges changes={changes} showNoChange={previous !== undefined} />
          )}
          <FullRevisionCollapsible facts={snapshot} />
        </ContentStack>
      )}
    />
  );
}

function diffReviewRevisions(rev: ManagementReview, previous: ManagementReview | undefined): FieldChange[] {
  if (!previous) return [];
  const changes: FieldChange[] = [];

  if (rev.status !== previous.status) {
    changes.push({
      key: "status",
      label: "Status",
      before: <ReviewStatusText status={previous.status} />,
      after: <ReviewStatusText status={rev.status} />,
    });
  }
  if (rev.title !== previous.title) {
    changes.push({ key: "title", label: "Title", before: <Text>{previous.title}</Text>, after: <Text>{rev.title}</Text> });
  }
  if (rev.reviewDate !== previous.reviewDate) {
    changes.push({
      key: "reviewDate",
      label: "Meeting date",
      before: <DateText value={previous.reviewDate} />,
      after: <DateText value={rev.reviewDate} />,
    });
  }
  if (norm(rev.summary) !== norm(previous.summary)) {
    changes.push({
      key: "summary",
      label: "Summary",
      before: previous.summary ? <WrittenText>{previous.summary}</WrittenText> : <Absent />,
      after: rev.summary ? <WrittenText>{rev.summary}</WrittenText> : <Absent />,
    });
  }
  const prevAttendees = formatAttendeesText(previous.attendees);
  const nextAttendees = formatAttendeesText(rev.attendees);
  if (prevAttendees !== nextAttendees) {
    changes.push({
      key: "attendees",
      label: "Attendees",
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
      label: "Decisions",
      before: prevDecisions ? <WrittenText>{prevDecisions}</WrittenText> : <Absent />,
      after: nextDecisions ? <WrittenText>{nextDecisions}</WrittenText> : <Absent />,
    });
  }

  return changes;
}

export function ManagementReviewRevisionItem({
  rev,
  previous,
}: {
  rev: ManagementReview;
  previous: ManagementReview | undefined;
}) {
  const changes = diffReviewRevisions(rev, previous);
  const coveredCount = rev.addressedCount + rev.notApplicableCount;
  const snapshot: SnapshotFact[] = [
    { key: "status", label: "Status", value: <ReviewStatusText status={rev.status} /> },
    { key: "title", label: "Title", value: <Text>{rev.title}</Text> },
    { key: "reviewDate", label: "Meeting date", value: <DateText value={rev.reviewDate} /> },
    {
      key: "inputs",
      label: "Topics covered",
      value: <Text hasTabularNumbers>{coveredCount} of {MANAGEMENT_REVIEW_INPUTS.length}</Text>,
    },
    ...(rev.attendees.length > 0
      ? [{ key: "attendees", label: "Attendees", value: <Text>{formatAttendeesText(rev.attendees)}</Text> }]
      : []),
    ...(rev.decisions.length > 0
      ? [{ key: "decisions", label: "Decisions", value: <WrittenText>{rev.decisions.map(formatDecisionText).join("\n")}</WrittenText> }]
      : []),
    ...(rev.summary ? [{ key: "summary", label: "Summary", value: <WrittenText>{rev.summary}</WrittenText> }] : []),
    ...rev.inputs
      .filter((item) => item.status !== "pending")
      .map((item) => ({
        key: `snap-input:${item.key}`,
        label: MANAGEMENT_REVIEW_INPUT_BY_KEY[item.key]?.topic ?? item.key,
        value: <WrittenText>{formatInputItem(item)}</WrittenText>,
      })),
  ];

  return (
    <ListItem
      label={(
        <InlineRow>
          <Text type="label">Revision {rev.revision}</Text>
          <ReviewStatusText status={rev.status} />
          {rev.revision === 1 && <Text type="supporting" color="secondary">Created</Text>}
        </InlineRow>
      )}
      description={(
        <ContentStack>
          <InlineFacts>
            <InlineFact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</InlineFact>
            <InlineFact><DateText value={rev.revisedAt} withTime /></InlineFact>
            <InlineFact>{coveredCount} of {MANAGEMENT_REVIEW_INPUTS.length} topics covered</InlineFact>
          </InlineFacts>
          {rev.revision > 1 && (
            <RevisionChanges changes={changes} showNoChange={previous !== undefined} />
          )}
          <FullRevisionCollapsible facts={snapshot} />
        </ContentStack>
      )}
    />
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
        label: "Status",
        before: <NonconformityStatusText status={previous.status} />,
        after: <NonconformityStatusText status={rev.status} />,
      });
    }
    if (rev.title !== previous.title) {
      changes.push({ key: "title", label: "Title", before: <Text>{previous.title}</Text>, after: <Text>{rev.title}</Text> });
    }
    if (rev.ownerMemberId !== previous.ownerMemberId) {
      changes.push({
        key: "owner",
        label: "Owner",
        before: <Person person={previous.owner} inline />,
        after: <Person person={rev.owner} inline />,
      });
    }
    if (rev.dueOn !== previous.dueOn) {
      changes.push({
        key: "dueOn",
        label: "Due date",
        before: <DateText value={previous.dueOn} />,
        after: <DateText value={rev.dueOn} />,
      });
    }
    if (norm(rev.dueReason) !== norm(previous.dueReason)) {
      changes.push({
        key: "dueReason",
        label: "Due date note",
        before: previous.dueReason ? <WrittenText>{previous.dueReason}</WrittenText> : <Absent />,
        after: rev.dueReason ? <WrittenText>{rev.dueReason}</WrittenText> : <Absent />,
      });
    }
    if ((rev.controlId ?? null) !== (previous.controlId ?? null)) {
      changes.push({
        key: "control",
        label: "Related control",
        before: previous.controlId ? <Text>{previous.controlTitle ?? `Control ${previous.controlId}`}</Text> : <Absent />,
        after: rev.controlId ? <Text>{rev.controlTitle ?? `Control ${rev.controlId}`}</Text> : <Absent />,
      });
    }
    if (norm(rev.description) !== norm(previous.description)) {
      changes.push({
        key: "description",
        label: "Description",
        before: <WrittenText>{previous.description}</WrittenText>,
        after: <WrittenText>{rev.description}</WrittenText>,
      });
    }
    if (norm(rev.correction) !== norm(previous.correction)) {
      changes.push({
        key: "correction",
        label: "Immediate correction",
        before: previous.correction ? <WrittenText>{previous.correction}</WrittenText> : <Absent />,
        after: rev.correction ? <WrittenText>{rev.correction}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.rootCause) !== norm(previous.rootCause)) {
      changes.push({
        key: "rootCause",
        label: "Root cause",
        before: previous.rootCause ? <WrittenText>{previous.rootCause}</WrittenText> : <Absent />,
        after: rev.rootCause ? <WrittenText>{rev.rootCause}</WrittenText> : <Absent />,
      });
    }
    if (norm(rev.correctiveAction) !== norm(previous.correctiveAction)) {
      changes.push({
        key: "correctiveAction",
        label: "Corrective action",
        before: previous.correctiveAction ? <WrittenText>{previous.correctiveAction}</WrittenText> : <Absent />,
        after: rev.correctiveAction ? <WrittenText>{rev.correctiveAction}</WrittenText> : <Absent />,
      });
    }
  }

  for (const review of addedReviews) {
    changes.push({
      key: `effectiveness:${review.id}`,
      label: "Effectiveness review",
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
  rev: Nonconformity;
  previous: Nonconformity | undefined;
  effectivenessReviews: readonly EffectivenessReview[];
}) {
  const changes = diffNonconformityRevisions(rev, previous, effectivenessReviews);
  const snapshot: SnapshotFact[] = [
    { key: "status", label: "Status", value: <NonconformityStatusText status={rev.status} /> },
    { key: "title", label: "Title", value: <Text>{rev.title}</Text> },
    { key: "severity", label: "Severity", value: <Text>{SEVERITY_LABELS[rev.severity]}</Text> },
    { key: "owner", label: "Owner", value: <Person person={rev.owner} inline /> },
    { key: "dueOn", label: "Due date", value: <DateText value={rev.dueOn} /> },
    { key: "description", label: "Description", value: <WrittenText>{rev.description}</WrittenText> },
    ...(rev.correction ? [{ key: "correction", label: "Immediate correction", value: <WrittenText>{rev.correction}</WrittenText> }] : []),
    ...(rev.rootCause ? [{ key: "rootCause", label: "Root cause", value: <WrittenText>{rev.rootCause}</WrittenText> }] : []),
    ...(rev.correctiveAction ? [{ key: "correctiveAction", label: "Corrective action", value: <WrittenText>{rev.correctiveAction}</WrittenText> }] : []),
    ...(rev.dueReason ? [{ key: "dueReason", label: "Due date note", value: <WrittenText>{rev.dueReason}</WrittenText> }] : []),
  ];

  return (
    <ListItem
      label={(
        <InlineRow>
          <Text type="label">Revision {rev.revision}</Text>
          <NonconformityStatusText status={rev.status} />
          {rev.revision === 1 && <Text type="supporting" color="secondary">Created</Text>}
        </InlineRow>
      )}
      description={(
        <ContentStack>
          <InlineFacts>
            <InlineFact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</InlineFact>
            <InlineFact><DateText value={rev.revisedAt} withTime /></InlineFact>
            <InlineFact>Due <DateText value={rev.dueOn} /></InlineFact>
          </InlineFacts>
          {rev.revision > 1 && (
            <RevisionChanges changes={changes} showNoChange={previous !== undefined} />
          )}
          <FullRevisionCollapsible facts={snapshot} />
        </ContentStack>
      )}
    />
  );
}
