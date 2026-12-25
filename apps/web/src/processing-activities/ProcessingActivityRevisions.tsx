import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import type { ApiError, WorkspaceAccess } from "../api";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure, Timeline, TimelineEntry } from "../ui/layout";
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { ActivityLifecycleText } from "./ProcessingActivityStatus";
import { useProcessingActivityRevisionsPageQuery } from "./queries";
import {
  formatReviewInterval,
  legalBasisKeys,
  processingActivityChangeLabel,
  processingRoleKeys,
  type ProcessingActivity,
} from "./types";

interface FieldRow {
  key: string;
  label: string;
  read: (activity: ProcessingActivity) => string | null;
  show: (activity: ProcessingActivity) => ReactNode;
  /** Long text: its old and new values stack instead of sharing one line. */
  isProse?: boolean;
}

function textRow(
  label: string,
  read: (activity: ProcessingActivity) => string | null,
  isProse = true,
): FieldRow {
  return {
    key: label,
    label,
    read,
    isProse,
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
    read: (activity) => String(readBool(activity)),
    show: (activity) => <Text>{readBool(activity) ? translate("processing.yes") : translate("processing.no")}</Text>,
  };
}

const REVISION_FIELD_ROWS: readonly FieldRow[] = [
  textRow("processing.name", (activity) => activity.name, false),
  textRow("processing.purpose", (activity) => activity.purpose),
  {
    key: "role",
    label: "processing.role",
    read: (activity) => activity.role,
    show: (activity) => <Text>{translate(processingRoleKeys[activity.role])}</Text>,
  },
  {
    key: "status",
    label: "processing.statusLabel",
    read: (activity) => activity.status,
    show: (activity) => <ActivityLifecycleText status={activity.status} />,
  },
  {
    key: "owner",
    label: "processing.owner",
    read: (activity) => activity.ownerMemberId,
    show: (activity) => <Person person={activity.owner} />,
  },
  {
    key: "legalBasis",
    label: "processing.legalBasis",
    read: (activity) => activity.legalBasis,
    show: (activity) => (activity.legalBasis ? <Text>{translate(legalBasisKeys[activity.legalBasis])}</Text> : null),
  },
  textRow("processing.legalBasisNotes", (activity) => activity.legalBasisNotes),
  textRow("processing.controllerDetails", (activity) => activity.controllerDetails),
  listRow("processing.dataSubjects", (activity) => activity.categoriesOfDataSubjects),
  listRow("processing.personalData", (activity) => activity.categoriesOfPersonalData),
  boolRow("processing.sensitive", (activity) => activity.specialCategories),
  boolRow("processing.largeScale", (activity) => activity.largeScale),
  listRow("processing.recipients", (activity) => activity.recipients),
  listRow("processing.processors", (activity) => activity.processors.map((vendor) => vendor.name)),
  textRow("processing.outsideEea", (activity) => activity.thirdCountryTransfers),
  textRow("processing.safeguard", (activity) => activity.transferSafeguard),
  textRow("processing.retentionPeriod", (activity) => activity.retentionPeriod, false),
  listRow("processing.securityMeasures", (activity) => activity.securityMeasures.map((control) => control.title)),
  listRow("processing.systems", (activity) => activity.systems.map((system) => system.name)),
  {
    key: "reviewIntervalDays",
    label: "processing.reviewInterval",
    read: (activity) => String(activity.reviewIntervalDays),
    show: (activity) => <Text>{formatReviewInterval(activity.reviewIntervalDays)}</Text>,
  },
  {
    key: "lastReviewedOn",
    label: "processing.lastReviewed",
    read: (activity) => activity.lastReviewedOn,
    show: (activity) => (activity.lastReviewedOn ? <DateText value={activity.lastReviewedOn} /> : null),
  },
  textRow("processing.reviewNote", (activity) => activity.reviewNote),
];

function Absent() {
  const { t } = useTranslation("privacy");
  return <Text color="secondary">{t("processing.notSet")}</Text>;
}

function RevisionEntry({
  revision,
  previous,
}: {
  revision: ProcessingActivity;
  previous: ProcessingActivity | undefined;
}) {
  const { t } = useTranslation("privacy");
  const changed = previous
    ? REVISION_FIELD_ROWS.filter((row) => row.read(revision) !== row.read(previous))
    : [];
  const snapshotRows = REVISION_FIELD_ROWS.filter(
    (row) => !changed.includes(row) && row.read(revision) !== null,
  );

  return (
    <TimelineEntry
      icon={revision.revision === 1 ? "oc:add" : revision.change === "reviewed" ? "oc:inReview" : "oc:draft"}
      title={t("processing.revisionEvent", {
        number: formatInlineCount(revision.revision),
        change: processingActivityChangeLabel(revision.change),
      })}
      at={<DateText value={revision.revisedAt} withTime />}
      by={[<Person key="by" person={revision.revisedBy} inline />]}
      changes={previous
        ? changed.map((row) => ({
          key: row.key,
          label: t(row.label),
          before: row.read(previous) === null ? <Absent /> : row.show(previous),
          after: row.read(revision) === null ? <Absent /> : row.show(revision),
          isProse: row.isProse,
        }))
        : undefined}
      fullLabel={t("processing.fullRevisionHint", { number: formatInlineCount(revision.revision) })}
      full={snapshotRows.length > 0 && (
        <Facts placement="stack" aria-label={t("processing.fullRevision")}>
          {snapshotRows.map((row) => (
            <MetadataListItem key={row.key} label={t(row.label)}>
              {row.show(revision)}
            </MetadataListItem>
          ))}
        </Facts>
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
  const { t } = useTranslation("privacy");
  const { revisions, hasLoaded, status, isFetching, page, hasMore, settled, goTo, retry } =
    useProcessingActivityRevisionsPageQuery(access, activityId);

  if (status === "unavailable") {
    return (
      <PageFailure
        kind="denied"
        title={t("processing.revisionsUnavailable")}
        description={t("processing.unverifiedRevisions")}
        action={<Button label={t("processing.recheckAccess")} variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }

  if (status === "loading" && !hasLoaded) {
    return <RegionSkeleton label={t("processing.loadingRevisions")} rows={3} />;
  }

  const showPagination = page > 1 || hasMore;

  return (
    <ContentStack>
      {status === "error" && (
        <PageFailure
          kind={hasLoaded ? "refresh" : "load"}
          announcement="alert"
          title={t("processing.revisionsFailed")}
          description={hasLoaded ? t("processing.lastPage") : undefined}
          action={<RetryButton isLoading={isFetching} onClick={retry} />}
        />
      )}

      {revisions.length === 0 && status !== "error" ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={page === 1 ? t("processing.noRevisions") : t("processing.noEarlierRevisions")}
          description={
            page === 1
              ? t("processing.revisionsHint")
              : t("processing.newerRevisions")
          }
        />
      ) : revisions.length > 0 ? (
        <Timeline aria-label={t("processing.revisionHistory")}>
          {revisions.map((revision, index) => {
            const nextOlder = revisions[index + 1];
            const previous =
              nextOlder && nextOlder.revision === revision.revision - 1 ? nextOlder : undefined;
            return (
              <RevisionEntry
                key={revision.revision}
                revision={revision}
                previous={previous}
              />
            );
          })}
        </Timeline>
      ) : null}

      {showPagination && (
        <Pager
          label={t("processing.revisionPages")}
          page={page}
          pageSize={REGISTER_PAGE_SIZE}
          itemCount={revisions.length}
          hasMore={hasMore}
          isDisabled={!settled}
          onChange={goTo}
        />
      )}
    </ContentStack>
  );
}
