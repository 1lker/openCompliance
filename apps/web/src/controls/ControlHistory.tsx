import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { evidenceTypeLabel, INTERVAL_LABELS } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control, ControlFieldChange, ControlRevision } from "./transport";
import { useControlHistory } from "./useControlHistory";

const STACKED_QUERY = "(width < 40rem)";

interface FieldRow {
  key: string;
  label: string;
  read: (control: Control) => string | null;
  show: (control: Control) => ReactNode;
  compareOnlyWhenBothPresent?: boolean;
}

function Absent() {
  return <Text color="secondary">None</Text>;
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
    show: (control) => (control.automatedRule
      ? <Text className="oc-machine-text">{control.automatedRule}</Text>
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

function renderServerChange(change: ControlFieldChange): RenderedChange {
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
    case "automated_rule":
      return {
        key: change.field,
        label: "Automated test",
        before: change.before ? <Text className="oc-machine-text">{change.before}</Text> : <Absent />,
        after: change.after ? <Text className="oc-machine-text">{change.after}</Text> : <Absent />,
      };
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
  }
}

function renderedChanges(revision: ControlRevision, previous: Control | undefined): RenderedChange[] {
  if (revision.changes !== undefined) {
    return revision.changes.map(renderServerChange);
  }
  if (!previous) return [];
  return CONTROL_HISTORY_FIELDS
    .filter((field) => {
      const before = field.read(previous);
      const after = field.read(revision);
      if (field.compareOnlyWhenBothPresent && (before === null || after === null)) return false;
      return before !== after;
    })
    .map((field) => ({
      key: field.key,
      label: field.label,
      before: field.read(previous) === null ? <Absent /> : field.show(previous),
      after: field.read(revision) === null ? <Absent /> : field.show(revision),
    }));
}

function FullRevisionFacts({ control, stacked }: { control: Control; stacked: boolean }) {
  const populated = CONTROL_HISTORY_FIELDS.filter((field) => field.read(control) !== null);
  return (
    <MetadataList aria-label="Full revision" label={stacked ? { position: "top" } : undefined}>
      {populated.map((field) => (
        <MetadataListItem key={field.key} label={field.label}>
          {field.show(control)}
        </MetadataListItem>
      ))}
    </MetadataList>
  );
}

function RevisionEntry({
  revision,
  previous,
  stacked,
}: {
  revision: ControlRevision;
  previous: Control | undefined;
  stacked: boolean;
}) {
  const changes = renderedChanges(revision, previous);
  const compared = revision.changes !== undefined || previous !== undefined;
  return (
    <li>
      <VStack gap={2}>
        <Text weight="semibold">
          Revision {revision.revision}
          {revision.revision === 1 ? " · Created" : ""}
        </Text>
        <HStack gap={1.5} wrap="wrap" vAlign="center">
          <MemberPerson person={revision.revisedBy} inline />
          <Text as="span" type="supporting" color="secondary" aria-hidden>·</Text>
          <Text type="supporting" color="secondary">
            <DateText value={revision.revisedAt} withTime />
          </Text>
        </HStack>
        {changes.length > 0 && (
          <MetadataList aria-label="Changed fields" label={stacked ? { position: "top" } : undefined}>
            {changes.map((change) => (
              <MetadataListItem key={change.key} label={change.label}>
                <VStack gap={1}>
                  <HStack gap={2} vAlign="start">
                    <Text type="supporting" color="secondary">Was</Text>
                    <StackItem size="fill">{change.before}</StackItem>
                  </HStack>
                  <HStack gap={2} vAlign="start">
                    <Text type="supporting" color="secondary">Now</Text>
                    <StackItem size="fill">{change.after}</StackItem>
                  </HStack>
                </VStack>
              </MetadataListItem>
            ))}
          </MetadataList>
        )}
        {revision.revision > 1 && compared && changes.length === 0 && (
          <Text as="p" type="supporting" color="secondary">No definition fields changed.</Text>
        )}
        <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision</Text>}>
          <FullRevisionFacts control={revision} stacked={stacked} />
        </Collapsible>
      </VStack>
    </li>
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
  const stacked = useMediaQuery(STACKED_QUERY);
  const { state, paging, retry, loadOlder } = useControlHistory(access, controlId, onAccessError);

  return (
    <Region title="Revision history" level={sectionLevel} headingId="control-history-heading">
      {state.kind === "loading" && (
        <Panel layout="rows" aria-busy>
          {[0, 1].map((row) => (
            <VStack key={row} gap={1.5}>
              <Skeleton height="var(--spacing-5)" width="35%" />
              <Skeleton height="var(--spacing-4)" width="55%" />
              <Skeleton height="var(--spacing-5)" width="80%" />
            </VStack>
          ))}
        </Panel>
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
            <Panel as="ul" layout="rows" aria-label="Control revisions">
              {state.revisions.map((revision) => (
                <RevisionEntry
                  key={revision.revision}
                  revision={revision}
                  previous={state.revisions.find(({ revision: number }) => number === revision.revision - 1)}
                  stacked={stacked}
                />
              ))}
            </Panel>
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
            <HStack>
              <Button
                label="Load older revisions"
                variant="secondary"
                isLoading={paging === "loading"}
                onClick={() => void loadOlder()}
              />
            </HStack>
          )}
        </>
      )}
    </Region>
  );
}
