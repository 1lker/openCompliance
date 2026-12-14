import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlReviewKeys } from "../control-reviews/queries";
import { listControlReviews } from "../control-reviews/transport";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { versionLabel } from "../test-catalog/display";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
  DividerRows,
  Facts,
  InlineFacts,
  InlineRow,
  MachineText,
  PageFailure,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { ListItem } from "@astryxdesign/core/List";
import { evidenceTypeLabel, INTERVAL_LABELS } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control, ControlFieldChange, ControlRetirement, ControlRevision } from "./transport";
import { useControlHistory } from "./useControlHistory";

const PROSE_FIELD_KEYS: ReadonlySet<string> = new Set([
  "title",
  "objective",
  "scope",
  "applicabilityRationale",
  "applicability_rationale",
]);

interface FieldRow {
  key: string;
  label: string;
  read: (control: Control) => string | null;
  show: (control: Control, entries?: readonly TestCatalogEntry[]) => ReactNode;
  compareOnlyWhenBothPresent?: boolean;
}

function Absent({ label = "Cleared" }: { label?: string }) {
  return <Text color="secondary">{label}</Text>;
}

const ABSENT_BEFORE_LABEL: Record<string, string> = {
  applicabilityRationale: "No rationale",
  applicability_rationale: "No rationale",
  evidenceCadence: "No evidence type",
  evidence_cadence: "No evidence type",
  evidenceInterval: "No interval",
  evidence_interval: "No interval",
  evidenceGraceDays: "No grace window",
  evidence_grace_days: "No grace window",
  evidenceAssignee: "No assignee",
  evidence_assignee: "No assignee",
  automatedRule: "No test",
  automated_rule: "No test",
  reviewIntervalMonths: "No interval",
  review_interval_months: "No interval",
};

function absentBeforeLabel(field: string): string {
  return ABSENT_BEFORE_LABEL[field] ?? "Cleared";
}

function absentAfterLabel(field: string): string {
  if (field === "evidenceInterval" || field === "evidence_interval"
    || field === "reviewIntervalMonths" || field === "review_interval_months") {
    return "No interval";
  }
  return "Cleared";
}

function entryTitle(entries: readonly TestCatalogEntry[] | undefined, rule: string): string | undefined {
  return entries?.find(
    (entry) => entry.ruleId === rule || entry.versions.some((version) => version.version === rule),
  )?.title;
}

function AutomatedRuleValue({
  rule,
  entries,
  includeVersion = false,
}: {
  rule: string;
  entries: readonly TestCatalogEntry[] | undefined;
  includeVersion?: boolean;
}) {
  const title = entryTitle(entries, rule);
  if (!title) return <MachineText>{rule}</MachineText>;
  if (!includeVersion) return <Text>{title}</Text>;
  return <InlineFacts tone="body" items={[title, versionLabel(rule)]} />;
}

function hasAutomatedRuleReference(revisions: readonly ControlRevision[]): boolean {
  return revisions.some((revision) => Boolean(revision.automatedRule)
    || revision.changes?.some((change) => change.field === "automated_rule") === true);
}

function RuleCatalogLoader({
  access,
  onAccessError,
  onEntries,
}: {
  access: WorkspaceAccess;
  onAccessError: (failure: unknown) => boolean;
  onEntries: (entries: readonly TestCatalogEntry[] | undefined) => void;
}) {
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const onAccessChange = useCallback((error?: ApiError) => { if (error) onAccessError(error); }, [onAccessError]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const entries = catalog.data?.value.entries;
  useEffect(() => {
    onEntries(entries);
  }, [entries, onEntries]);
  return null;
}

function formatGraceDays(days: number): string {
  return days === 1 ? "1 day" : `${days} days`;
}

function formatReviewInterval(months: number): string {
  return months === 1 ? "Every month" : `Every ${months} months`;
}

const CONTROL_HISTORY_FIELDS: readonly FieldRow[] = [
  {
    key: "title",
    label: "Title",
    read: (control) => control.title,
    show: (control) => <Text>{control.title}</Text>,
  },
  {
    key: "objective",
    label: "Objective",
    read: (control) => control.objective,
    show: (control) => <WrittenText>{control.objective}</WrittenText>,
  },
  {
    key: "scope",
    label: "Scope",
    read: (control) => control.scope,
    show: (control) => <WrittenText>{control.scope}</WrittenText>,
  },
  {
    key: "owner",
    label: "Owner",
    read: (control) => control.ownerMemberId,
    show: (control) => <MemberPerson person={control.owner} operator={control.ownerActive} inline />,
  },
  {
    key: "applicability",
    label: "Applicability",
    read: (control) => control.applicability,
    show: (control) => <Text>{control.applicability === "applicable" ? "Applicable" : "Excluded"}</Text>,
  },
  {
    key: "applicabilityRationale",
    label: "Applicability rationale",
    read: (control) => control.applicabilityRationale ?? null,
    show: (control) => (control.applicabilityRationale ? <WrittenText>{control.applicabilityRationale}</WrittenText> : <Absent />),
  },
  {
    key: "nextReviewOn",
    label: "Next review",
    read: (control) => control.nextReviewOn,
    show: (control) => <DateText value={control.nextReviewOn} />,
  },
  {
    key: "evidenceCadence",
    label: "Evidence type",
    read: (control) => control.evidenceCadence ?? null,
    show: (control) => <Text>{evidenceTypeLabel(control.evidenceCadence)}</Text>,
  },
  {
    key: "evidenceInterval",
    label: "Collection interval",
    read: (control) => control.evidenceInterval ?? null,
    show: (control) => (control.evidenceInterval ? <Text>{INTERVAL_LABELS[control.evidenceInterval]}</Text> : <Absent />),
  },
  {
    key: "evidenceGraceDays",
    label: "Grace window",
    read: (control) => (control.evidenceGraceDays != null ? String(control.evidenceGraceDays) : null),
    show: (control) => (control.evidenceGraceDays != null ? <Text>{formatGraceDays(control.evidenceGraceDays)}</Text> : <Absent />),
  },
  {
    key: "evidenceAssignee",
    label: "Evidence assignee",
    read: (control) => control.evidenceAssigneeMemberId ?? null,
    show: (control) => (control.evidenceAssigneeMemberId
      ? <MemberPerson person={control.evidenceAssignee} inline />
      : <Absent />),
  },
  {
    key: "automatedRule",
    label: "Automated test",
    read: (control) => control.automatedRule ?? null,
    show: (control, entries) => (control.automatedRule
      ? <AutomatedRuleValue rule={control.automatedRule} entries={entries} />
      : <Absent />),
  },
  {
    key: "reviewIntervalMonths",
    label: "Review interval",
    read: (control) => (control.reviewIntervalMonths != null ? String(control.reviewIntervalMonths) : null),
    show: (control) => (control.reviewIntervalMonths != null
      ? <Text>{formatReviewInterval(control.reviewIntervalMonths)}</Text>
      : <Absent />),
    compareOnlyWhenBothPresent: true,
  },
];

interface RenderedChange {
  key: string;
  label: string;
  before: ReactNode;
  after: ReactNode;
}

function renderServerChange(
  change: ControlFieldChange,
  entries: readonly TestCatalogEntry[] | undefined,
): RenderedChange {
  switch (change.field) {
    case "title":
      return { key: change.field, label: "Title", before: <Text>{change.before}</Text>, after: <Text>{change.after}</Text> };
    case "objective":
      return { key: change.field, label: "Objective", before: <WrittenText>{change.before}</WrittenText>, after: <WrittenText>{change.after}</WrittenText> };
    case "scope":
      return { key: change.field, label: "Scope", before: <WrittenText>{change.before}</WrittenText>, after: <WrittenText>{change.after}</WrittenText> };
    case "owner":
      return { key: change.field, label: "Owner", before: <Person person={change.before} inline />, after: <Person person={change.after} inline /> };
    case "applicability":
      return {
        key: change.field,
        label: "Applicability",
        before: <Text>{change.before === "applicable" ? "Applicable" : "Excluded"}</Text>,
        after: <Text>{change.after === "applicable" ? "Applicable" : "Excluded"}</Text>,
      };
    case "applicability_rationale":
      return {
        key: change.field,
        label: "Applicability rationale",
        before: change.before ? <WrittenText>{change.before}</WrittenText> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <WrittenText>{change.after}</WrittenText> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "next_review_on":
      return {
        key: change.field,
        label: "Next review",
        before: <DateText value={change.before} />,
        after: <DateText value={change.after} />,
      };
    case "evidence_cadence":
      return {
        key: change.field,
        label: "Evidence type",
        before: change.before ? <Text>{evidenceTypeLabel(change.before)}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <Text>{evidenceTypeLabel(change.after)}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "automated_rule": {
      const sameEntry = Boolean(
        change.before && change.after
        && entryTitle(entries, change.before)
        && entryTitle(entries, change.before) === entryTitle(entries, change.after),
      );
      return {
        key: change.field,
        label: "Automated test",
        before: change.before
          ? <AutomatedRuleValue rule={change.before} entries={entries} includeVersion={sameEntry} />
          : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after
          ? <AutomatedRuleValue rule={change.after} entries={entries} includeVersion={sameEntry} />
          : <Absent label={absentAfterLabel(change.field)} />,
      };
    }
    case "evidence_interval":
      return {
        key: change.field,
        label: "Collection interval",
        before: change.before ? <Text>{INTERVAL_LABELS[change.before]}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <Text>{INTERVAL_LABELS[change.after]}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "evidence_grace_days":
      return {
        key: change.field,
        label: "Grace window",
        before: change.before != null ? <Text>{formatGraceDays(change.before)}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after != null ? <Text>{formatGraceDays(change.after)}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "evidence_assignee":
      return {
        key: change.field,
        label: "Evidence assignee",
        before: change.before ? <Person person={change.before} inline /> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <Person person={change.after} inline /> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "review_interval_months":
      return {
        key: change.field,
        label: "Review interval",
        before: change.before != null ? <Text>{formatReviewInterval(change.before)}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after != null ? <Text>{formatReviewInterval(change.after)}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
  }
}

function renderedChanges(
  revision: ControlRevision,
  previous: Control | undefined,
  entries: readonly TestCatalogEntry[] | undefined,
): RenderedChange[] {
  if (revision.changes !== undefined) {
    return revision.changes.map((change) => renderServerChange(change, entries));
  }
  if (!previous) return [];
  return CONTROL_HISTORY_FIELDS
    .filter((field) => {
      const before = field.read(previous);
      const after = field.read(revision);
      if (field.compareOnlyWhenBothPresent && (before === null || after === null)) return false;
      return before !== after;
    })
    .map((field) => {
      if (field.key === "automatedRule") {
        const beforeRule = previous.automatedRule ?? null;
        const afterRule = revision.automatedRule ?? null;
        const sameEntry = Boolean(
          beforeRule && afterRule
          && entryTitle(entries, beforeRule)
          && entryTitle(entries, beforeRule) === entryTitle(entries, afterRule),
        );
        return {
          key: field.key,
          label: field.label,
          before: beforeRule
            ? <AutomatedRuleValue rule={beforeRule} entries={entries} includeVersion={sameEntry} />
            : <Absent label={absentBeforeLabel(field.key)} />,
          after: afterRule
            ? <AutomatedRuleValue rule={afterRule} entries={entries} includeVersion={sameEntry} />
            : <Absent label={absentAfterLabel(field.key)} />,
        };
      }
      return {
        key: field.key,
        label: field.label,
        before: field.read(previous) === null
          ? <Absent label={absentBeforeLabel(field.key)} />
          : field.show(previous, entries),
        after: field.read(revision) === null
          ? <Absent label={absentAfterLabel(field.key)} />
          : field.show(revision, entries),
      };
    });
}

function FullRevisionFacts({
  control,
  entries,
}: {
  control: Control;
  entries: readonly TestCatalogEntry[] | undefined;
}) {
  const populated = CONTROL_HISTORY_FIELDS.filter((field) => field.read(control) !== null);
  const metaFields = populated.filter((field) => !PROSE_FIELD_KEYS.has(field.key));
  const proseFields = populated.filter((field) => PROSE_FIELD_KEYS.has(field.key));
  return (
    <ContentStack role="group" aria-label="Full revision">
      {metaFields.length > 0 && (
        <Facts aria-label="Revision metadata">
          {metaFields.map((field) => (
            <MetadataListItem key={field.key} label={field.label}>
              {field.show(control, entries)}
            </MetadataListItem>
          ))}
        </Facts>
      )}
      {proseFields.length > 0 && (
        <Facts placement="stack" aria-label="Revision details">
          {proseFields.map((field) => (
            <MetadataListItem key={field.key} label={field.label}>
              {field.show(control, entries)}
            </MetadataListItem>
          ))}
        </Facts>
      )}
    </ContentStack>
  );
}

function RetirementEntry({ retirement }: { retirement: ControlRetirement }) {
  return (
    <ContentStack>
      <TightStack>
        <Text weight="semibold">Retired</Text>
        <InlineFacts
          items={[
            <MemberPerson key="by" person={retirement.retiredBy} inline />,
            <DateText key="at" value={retirement.retiredAt} withTime />,
          ]}
        />
      </TightStack>
      {retirement.reason && (
        <WrittenText as="p">{retirement.reason}</WrittenText>
      )}
    </ContentStack>
  );
}

function RevisionEntry({
  revision,
  previous,
  entries,
}: {
  revision: ControlRevision;
  previous: Control | undefined;
  entries: readonly TestCatalogEntry[] | undefined;
}) {
  const changes = renderedChanges(revision, previous, entries);
  const compared = revision.changes !== undefined || previous !== undefined;
  return (
    <ContentStack>
      <TightStack>
        <Text weight="semibold">Revision {revision.revision}</Text>
        <InlineFacts
          items={[
            revision.revision === 1 && "Created",
            revision.handover && "Handed over",
            <MemberPerson key="by" person={revision.revisedBy} inline />,
            <DateText key="at" value={revision.revisedAt} withTime />,
          ]}
        />
      </TightStack>
      {changes.length > 0 && (
        <Facts placement="stack" aria-label="Changed fields">
          {changes.map((change) => (
            <MetadataListItem key={change.key} label={change.label}>
              {PROSE_FIELD_KEYS.has(change.key) ? (
                <TightStack>
                  <TightStack>
                    <Text type="supporting" color="secondary">Previous</Text>
                    {change.before}
                  </TightStack>
                  <TightStack>
                    <Text type="supporting" color="secondary">Updated</Text>
                    {change.after}
                  </TightStack>
                </TightStack>
              ) : (
                <InlineRow>
                  {change.before}
                  <Text as="span" type="supporting" color="secondary" aria-hidden>→</Text>
                  {change.after}
                </InlineRow>
              )}
            </MetadataListItem>
          ))}
        </Facts>
      )}
      {revision.handover && <WrittenText as="p">{revision.handover.reason}</WrittenText>}
      {revision.revision > 1 && compared && changes.length === 0 && (
        <Text as="p" color="secondary">No definition fields changed.</Text>
      )}
      <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision</Text>}>
        <FullRevisionFacts control={revision} entries={entries} />
      </Collapsible>
    </ContentStack>
  );
}

export default function ControlHistory({
  access,
  controlId,
  onAccessError,
}: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const { state, paging, retry, loadOlder } = useControlHistory(access, controlId, onAccessError);
  const [catalogEntries, setCatalogEntries] = useState<readonly TestCatalogEntry[] | undefined>(undefined);
  useEffect(() => {
    setCatalogEntries(undefined);
  }, [access.workspaceId, access.memberId, access.role]);
  const needsCatalog = state.kind === "ready" && hasAutomatedRuleReference(state.revisions);

  const reviews = useQuery({
    queryKey: [...controlReviewKeys.control(access, controlId), "history-summary"] as const,
    queryFn: ({ signal }) => listControlReviews(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });
  const retirement = state.kind === "ready" ? state.revisions[0]?.retirement ?? null : null;
  const recordedReviews = reviews.data?.reviews ?? [];

  return (
    <>
      <Region title="Revision history" level={sectionLevel} headingId="control-history-heading">
        {needsCatalog && (
          <RuleCatalogLoader
            key={`${access.workspaceId}:${access.memberId}:${access.role}`}
            access={access}
            onAccessError={onAccessError}
            onEntries={setCatalogEntries}
          />
        )}
        {state.kind === "loading" && (
          <RegionSkeleton label="Loading revision history" rows={2} />
        )}
        {state.kind === "error" && (
          <PageFailure
            kind="load"
            title="Could not load revision history."
            onRetry={retry}
          />
        )}
        {state.kind === "ready" && (
          <>
            {!state.revisions.length ? (
              <EmptyState
                isCompact
                headingLevel={subsectionLevel}
                title="No revisions recorded"
                description="Saved revisions appear here after this control is created or updated."
              />
            ) : (
              <DividerRows aria-label="Control revisions">
                {retirement && <RetirementEntry key="retired" retirement={retirement} />}
                {state.revisions.map((revision) => (
                  <RevisionEntry
                    key={revision.revision}
                    revision={revision}
                    previous={state.revisions.find(({ revision: number }) => number === revision.revision - 1)}
                    entries={catalogEntries}
                  />
                ))}
              </DividerRows>
            )}
            {paging === "error" && (
              <PageFailure
                kind="load"
                title="Could not load older revisions."
                onRetry={() => void loadOlder()}
              />
            )}
            {state.nextBefore && paging !== "error" && (
              <Actions>
                <Button
                  label="Load older revisions"
                  variant="secondary"
                  isLoading={paging === "loading"}
                  onClick={() => void loadOlder()}
                />
              </Actions>
            )}
          </>
        )}
      </Region>
      {recordedReviews.length > 0 && (
        <Region title="Review history" level={sectionLevel} headingId="control-history-reviews-heading">
          <Rows aria-label="Recorded review history">
            {recordedReviews.map((review) => (
              <ListItem
                key={review.id}
                label={<LifecycleText kind="control_review" state={review.outcome} />}
                description={(
                  <TightStack>
                    <InlineFacts
                      items={[
                        <bdi key="by">{personInSentence(review.reviewedBy)}</bdi>,
                        <DateText key="at" value={review.reviewedAt} withTime />,
                        `Revision ${review.revision}${review.resultRevision ? ` → ${review.resultRevision}` : ""}`,
                      ]}
                    />
                    <WrittenText as="p">{review.note}</WrittenText>
                  </TightStack>
                )}
              />
            ))}
          </Rows>
        </Region>
      )}
    </>
  );
}
