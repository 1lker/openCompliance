import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { MemberPerson } from "../people/useMemberPeople";
import { versionLabel } from "../test-catalog/display";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
  DividerRows,
  Facts,
  InlineRow,
  MachineText,
  Region,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { evidenceTypeLabel, INTERVAL_LABELS } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control, ControlFieldChange, ControlRevision } from "./transport";
import { useControlHistory } from "./useControlHistory";

interface FieldRow {
  key: string;
  label: string;
  read: (control: Control) => string | null;
  show: (control: Control, entries?: readonly TestCatalogEntry[]) => ReactNode;
  compareOnlyWhenBothPresent?: boolean;
}

function Absent() {
  return <Text color="secondary">None</Text>;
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
  return <Text>{includeVersion ? `${title} · ${versionLabel(rule)}` : title}</Text>;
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
        before: change.before ? <WrittenText>{change.before}</WrittenText> : <Absent />,
        after: change.after ? <WrittenText>{change.after}</WrittenText> : <Absent />,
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
        before: <Text>{evidenceTypeLabel(change.before)}</Text>,
        after: <Text>{evidenceTypeLabel(change.after)}</Text>,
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
        before: change.before ? <AutomatedRuleValue rule={change.before} entries={entries} includeVersion={sameEntry} /> : <Absent />,
        after: change.after ? <AutomatedRuleValue rule={change.after} entries={entries} includeVersion={sameEntry} /> : <Absent />,
      };
    }
    case "evidence_interval":
      return {
        key: change.field,
        label: "Collection interval",
        before: change.before ? <Text>{INTERVAL_LABELS[change.before]}</Text> : <Absent />,
        after: change.after ? <Text>{INTERVAL_LABELS[change.after]}</Text> : <Absent />,
      };
    case "evidence_grace_days":
      return {
        key: change.field,
        label: "Grace window",
        before: change.before != null ? <Text>{formatGraceDays(change.before)}</Text> : <Absent />,
        after: change.after != null ? <Text>{formatGraceDays(change.after)}</Text> : <Absent />,
      };
    case "evidence_assignee":
      return {
        key: change.field,
        label: "Evidence assignee",
        before: change.before ? <Person person={change.before} inline /> : <Absent />,
        after: change.after ? <Person person={change.after} inline /> : <Absent />,
      };
    case "review_interval_months":
      return {
        key: change.field,
        label: "Review interval",
        before: change.before != null ? <Text>{formatReviewInterval(change.before)}</Text> : <Absent />,
        after: change.after != null ? <Text>{formatReviewInterval(change.after)}</Text> : <Absent />,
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
          before: beforeRule ? <AutomatedRuleValue rule={beforeRule} entries={entries} includeVersion={sameEntry} /> : <Absent />,
          after: afterRule ? <AutomatedRuleValue rule={afterRule} entries={entries} includeVersion={sameEntry} /> : <Absent />,
        };
      }
      return {
        key: field.key,
        label: field.label,
        before: field.read(previous) === null ? <Absent /> : field.show(previous, entries),
        after: field.read(revision) === null ? <Absent /> : field.show(revision, entries),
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
  return (
    <Facts placement="stack" aria-label="Full revision">
      {populated.map((field) => (
        <MetadataListItem key={field.key} label={field.label}>
          {field.show(control, entries)}
        </MetadataListItem>
      ))}
    </Facts>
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
        <Text weight="semibold">
          Revision {revision.revision}
          {revision.revision === 1 ? " · Created" : ""}
        </Text>
        <InlineRow>
          <MemberPerson person={revision.revisedBy} inline />
          <Text as="span" type="supporting" color="secondary" aria-hidden>·</Text>
          <Text type="supporting" color="secondary">
            <DateText value={revision.revisedAt} withTime />
          </Text>
        </InlineRow>
      </TightStack>
      {changes.length > 0 && (
        <Facts placement="stack" aria-label="Changed fields">
          {changes.map((change) => (
            <MetadataListItem key={change.key} label={change.label}>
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
            </MetadataListItem>
          ))}
        </Facts>
      )}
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

  return (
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
        <Banner
          status="error"
          role="alert"
          title="Could not load revision history."
          endContent={<Button label="Retry" variant="secondary" onClick={retry} />}
        />
      )}
      {state.kind === "ready" && (
        <>
          {!state.revisions.length ? (
            <EmptyState
              isCompact
              headingLevel={subsectionLevel}
              title="No revisions recorded."
              description="Saved revisions appear here after this control is created or updated."
            />
          ) : (
            <DividerRows aria-label="Control revisions">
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
            <Banner
              status="error"
              role="alert"
              title="Could not load older revisions."
              endContent={<Button label="Retry" variant="secondary" onClick={() => void loadOlder()} />}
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
  );
}
