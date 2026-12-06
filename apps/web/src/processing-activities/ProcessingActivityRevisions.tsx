import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { ActivityLifecycleText } from "./ProcessingActivityStatus";
import { useProcessingActivityRevisionsPageQuery } from "./queries";
import {
  formatReviewInterval,
  legalBasisLabels,
  processingActivityChangeLabel,
  processingRoleArticleLabels,
  type ProcessingActivity,
} from "./types";

interface FieldRow {
  key: string;
  label: string;
  read: (activity: ProcessingActivity) => string | null;
  show: (activity: ProcessingActivity) => ReactNode;
}

function textRow(label: string, read: (activity: ProcessingActivity) => string | null): FieldRow {
  return {
    key: label,
    label,
    read,
    show: (activity) => {
      const value = read(activity);
      return value !== null ? <WrittenText>{value}</WrittenText> : null;
    },
  };
}

function listRow(label: string, readList: (activity: ProcessingActivity) => readonly string[]): FieldRow {
  return {
    key: label,
    label,
    read: (activity) => {
      const items = readList(activity);
      return items.length > 0 ? items.join(", ") : null;
    },
    show: (activity) => {
      const items = readList(activity);
      return items.length > 0 ? <Text>{items.join(", ")}</Text> : null;
    },
  };
}

function boolRow(label: string, readBool: (activity: ProcessingActivity) => boolean): FieldRow {
  return {
    key: label,
    label,
    read: (activity) => (readBool(activity) ? "Yes" : "No"),
    show: (activity) => <Text>{readBool(activity) ? "Yes" : "No"}</Text>,
  };
}

const REVISION_FIELD_ROWS: readonly FieldRow[] = [
  textRow("Name", (activity) => activity.name),
  textRow("Purpose", (activity) => activity.purpose),
  {
    key: "role",
    label: "Role",
    read: (activity) => activity.role,
    show: (activity) => <Text>{processingRoleArticleLabels[activity.role]}</Text>,
  },
  {
    key: "status",
    label: "Status",
    read: (activity) => activity.status,
    show: (activity) => <ActivityLifecycleText status={activity.status} />,
  },
  {
    key: "owner",
    label: "Owner",
    read: (activity) => activity.ownerMemberId,
    show: (activity) => <Person person={activity.owner} />,
  },
  {
    key: "legalBasis",
    label: "Legal basis",
    read: (activity) => activity.legalBasis,
    show: (activity) => (activity.legalBasis ? <Text>{legalBasisLabels[activity.legalBasis]}</Text> : null),
  },
  textRow("Legal basis notes", (activity) => activity.legalBasisNotes),
  textRow("Controller details", (activity) => activity.controllerDetails),
  listRow("Categories of data subjects", (activity) => activity.categoriesOfDataSubjects),
  listRow("Categories of personal data", (activity) => activity.categoriesOfPersonalData),
  boolRow("Special categories of personal data", (activity) => activity.specialCategories),
  boolRow("Large-scale processing", (activity) => activity.largeScale),
  listRow("Recipients", (activity) => activity.recipients),
  listRow("Processors", (activity) => activity.processors.map((vendor) => vendor.name)),
  textRow("Third-country transfers", (activity) => activity.thirdCountryTransfers),
  textRow("Transfer safeguard", (activity) => activity.transferSafeguard),
  textRow("Retention period", (activity) => activity.retentionPeriod),
  listRow("Security measures", (activity) => activity.securityMeasures.map((control) => control.title)),
  listRow("Systems", (activity) => activity.systems.map((system) => system.name)),
  {
    key: "reviewIntervalDays",
    label: "Review interval",
    read: (activity) => String(activity.reviewIntervalDays),
    show: (activity) => <Text>{formatReviewInterval(activity.reviewIntervalDays)}</Text>,
  },
  {
    key: "lastReviewedOn",
    label: "Last reviewed",
    read: (activity) => activity.lastReviewedOn,
    show: (activity) => (activity.lastReviewedOn ? <DateText value={activity.lastReviewedOn} /> : null),
  },
  textRow("Review note", (activity) => activity.reviewNote),
];

function Absent() {
  return <Text color="secondary">None</Text>;
}

function RevisionEntry({
  revision,
  previous,
  narrow,
}: {
  revision: ProcessingActivity;
  previous: ProcessingActivity | undefined;
  narrow: boolean;
}) {
  const changed = previous
    ? REVISION_FIELD_ROWS.filter((row) => row.read(revision) !== row.read(previous))
    : [];
  const snapshotRows = REVISION_FIELD_ROWS.filter(
    (row) => !changed.includes(row) && row.read(revision) !== null,
  );

  return (
    <ListItem
      label={(
        <Text weight="semibold">
          Revision {revision.revision} · {processingActivityChangeLabel(revision.change)}
        </Text>
      )}
      description={(
        <VStack gap={2}>
          <HStack gap={1.5} wrap="wrap" vAlign="center">
            <Person person={revision.revisedBy} inline />
            <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
            <Text type="supporting" color="secondary">
              <DateText value={revision.revisedAt} withTime />
            </Text>
          </HStack>

          {previous && changed.length > 0 && (
            <MetadataList label={narrow ? { position: "top" } : undefined}>
              {changed.map((row) => (
                <MetadataListItem key={row.key} label={row.label}>
                  <VStack gap={1}>
                    <HStack gap={2} vAlign="start">
                      <Text type="supporting" color="secondary">Was</Text>
                      <StackItem size="fill">
                        {row.read(previous) === null ? <Absent /> : row.show(previous)}
                      </StackItem>
                    </HStack>
                    <HStack gap={2} vAlign="start">
                      <Text type="supporting" color="secondary">Now</Text>
                      <StackItem size="fill">
                        {row.read(revision) === null ? <Absent /> : row.show(revision)}
                      </StackItem>
                    </HStack>
                  </VStack>
                </MetadataListItem>
              ))}
            </MetadataList>
          )}

          {snapshotRows.length > 0 && (
            <Collapsible
              defaultIsOpen={false}
              trigger={<Text as="span">Show full revision {revision.revision}</Text>}
            >
              <MetadataList label={narrow ? { position: "top" } : undefined}>
                {snapshotRows.map((row) => (
                  <MetadataListItem key={row.key} label={row.label}>
                    {row.show(revision)}
                  </MetadataListItem>
                ))}
              </MetadataList>
            </Collapsible>
          )}
        </VStack>
      )}
    />
  );
}

/** Append-only revision history for a processing activity, newest first (DESIGN.md Pattern 1). */
export default function ProcessingActivityRevisions({
  access,
  activityId,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  activityId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const { revisions, hasLoaded, status, isFetching, page, hasMore, settled, goTo, retry } =
    useProcessingActivityRevisionsPageQuery(access, activityId, onAccessChange);

  if (status === "unavailable") {
    return (
      <Banner
        status="warning"
        role="alert"
        collapsible={false}
        title="Revision history unavailable"
        description="Could not confirm access to revision history in this workspace."
        endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }

  if (status === "loading" && !hasLoaded) {
    return (
      <VStack gap={3} role="status" aria-busy="true" aria-label="Loading revisions">
        {[0, 1, 2].map((index) => (
          <Skeleton key={index} width="100%" height="var(--spacing-10)" />
        ))}
      </VStack>
    );
  }

  const showPagination = page > 1 || hasMore;

  return (
    <VStack gap={3}>
      {status === "error" && (
        <Banner
          status="error"
          role="alert"
          collapsible={false}
          title="Revision history could not be loaded."
          description={hasLoaded ? "Showing the last loaded page." : undefined}
          endContent={
            <Button label="Retry" variant="secondary" isLoading={isFetching} onClick={retry} />
          }
        />
      )}

      {revisions.length === 0 && status !== "error" ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={page === 1 ? "No revisions recorded" : "No earlier revisions on this page"}
          description={
            page === 1
              ? "Revisions appear here whenever this activity is created or updated."
              : "Return to the previous page to see newer revisions."
          }
        />
      ) : revisions.length > 0 ? (
        <List aria-label="Revision history" hasDividers edge="flush">
          {revisions.map((revision, index) => {
            const nextOlder = revisions[index + 1];
            const previous =
              nextOlder && nextOlder.revision === revision.revision - 1 ? nextOlder : undefined;
            return (
              <RevisionEntry
                key={revision.revision}
                revision={revision}
                previous={previous}
                narrow={narrow}
              />
            );
          })}
        </List>
      ) : null}

      {showPagination && (
        <Pagination
          variant="none"
          label="Revision history pages"
          page={page}
          hasMore={hasMore}
          isDisabled={!settled}
          onChange={goTo}
        />
      )}
    </VStack>
  );
}
