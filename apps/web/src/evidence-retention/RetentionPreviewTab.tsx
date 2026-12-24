import { Trans, useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { EmptyState, InlineFacts, ItemLines, PageFailure, Region, RegisterTable, TruncatedMachineValue } from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { memberOfPeopleRecord } from "./peopleRecordSources";
import { blockerLabel, blockerReason } from "./blockerText";
import {
  blockerKindLabel,
  type RetentionBlocker,
  type RetentionHeldItem,
  type RetentionPreviewItem,
  type RetentionPreviewResponse,
} from "./types";

/**
 * The record of a preview row. A workspace member's people record reads as that person; the server names a
 * member with no display name and no email by their ID, which is never shown as the name.
 */
function RecordLines({
  item,
  supporting,
  body,
}: {
  item: Pick<RetentionPreviewItem, "evidenceClass" | "recordId" | "label">;
  supporting: ReactNode;
  body?: ReactNode;
}) {
  const { t } = useTranslation("workspace-admin");
  const memberId = memberOfPeopleRecord(item);
  if (memberId === null) {
    let label = item.label;
    if (item.evidenceClass === "people_records") {
      const { recordId } = item;
      if (recordId.startsWith("hr_roster:")) {
        label = t("retention.preview.roster", { provider: recordId.slice("hr_roster:".length) });
      } else if (recordId.startsWith("training_snapshot:")) {
        label = t("retention.preview.training", { provider: recordId.slice("training_snapshot:".length) });
      } else if (recordId.startsWith("vendor_contact:")) {
        label = t("retention.preview.contact", { id: recordId.slice("vendor_contact:".length) });
      }
    }
    return <ItemLines lead={<Text weight="semibold">{label}</Text>} supporting={supporting} body={body} />;
  }
  return (
    <Person
      person={{ id: memberId, displayName: item.label === memberId ? "" : item.label }}
      lines={<ItemLines supporting={supporting} body={body} />}
    />
  );
}

function BlockerList({ blockers }: { blockers: readonly RetentionBlocker[] }) {
  const { t } = useTranslation("workspace-admin");
  const primary = blockers[0];
  if (!primary) return null;
  const remaining = blockers.length - 1;
  return (
    <ItemLines
      lead={<Text weight="semibold">{t("retention.preview.blocker", { kind: blockerKindLabel(primary.kind), label: blockerLabel(primary) })}</Text>}
      supporting={(
        <InlineFacts
          items={[
            blockerReason(primary) || false,
            remaining > 0
              ? t("retention.preview.more", { count: remaining, value: formatNumber(remaining) })
              : false,
          ]}
        />
      )}
    />
  );
}

function NarrowBlockerSummary({ blockers }: { blockers: readonly RetentionBlocker[] }) {
  const { t } = useTranslation("workspace-admin");
  const primary = blockers[0];
  if (!primary) return null;
  const remaining = blockers.length - 1;
  return (
    <InlineFacts
      items={[
        t("retention.preview.blocker", { kind: blockerKindLabel(primary.kind), label: blockerLabel(primary) }),
        remaining > 0
          ? t("retention.preview.more", { count: remaining, value: formatNumber(remaining) })
          : blockerReason(primary) || false,
      ]}
    />
  );
}

export function RetentionPreviewTab({
  preview,
  isPending,
  isFetching,
  isError,
  onRetry,
}: {
  preview: RetentionPreviewResponse | undefined;
  isPending: boolean;
  isFetching: boolean;
  isError: boolean;
  onRetry: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const eligibleColumns: TableColumn<RetentionPreviewItem>[] = [
    {
      key: "class",
      header: t("retention.preview.class"),
      width: proportional(1.2),
      renderCell: (item) => <Text>{t(`retention.classes.${item.evidenceClass}`)}</Text>,
    },
    {
      key: "record",
      header: t("retention.record"),
      width: proportional(2),
      renderCell: (item) => <RecordLines item={item} supporting={<TruncatedMachineValue value={item.recordId} />} />,
    },
    {
      key: "digest",
      header: t("retention.originalDigest"),
      width: proportional(1.5),
      renderCell: (item) => <TruncatedMachineValue value={item.originalDigest} />,
    },
    {
      key: "recordedAt",
      header: t("retention.recorded"),
      width: proportional(1.1),
      renderCell: (item) => <Text hasTabularNumbers><DateText value={item.recordedAt} /></Text>,
    },
    {
      key: "retentionDueAt",
      header: t("retention.retentionDue"),
      width: proportional(1.1),
      renderCell: (item) => <Text hasTabularNumbers><DateText value={item.retentionDueAt} /></Text>,
    },
  ];

  const eligibleNarrowColumns: TableColumn<RetentionPreviewItem>[] = [
    {
      key: "record",
      header: t("retention.preview.eligibleRecord"),
      width: proportional(1),
      renderCell: (item) => (
        <RecordLines
          item={item}
          supporting={(
            <InlineFacts
              items={[
                t(`retention.classes.${item.evidenceClass}`),
                <TruncatedMachineValue key="id" value={item.recordId} as="span" />,
                <Trans ns="workspace-admin" i18nKey="retention.dueDate" components={{ date: <DateText value={item.retentionDueAt} /> }} />,
              ]}
            />
          )}
          body={(
            <InlineFacts
              items={[
                <TruncatedMachineValue key="digest" value={item.originalDigest} as="span" />,
                <Trans ns="workspace-admin" i18nKey="retention.recordedDate" components={{ date: <DateText value={item.recordedAt} /> }} />,
              ]}
            />
          )}
        />
      ),
    },
  ];

  const heldColumns: TableColumn<RetentionHeldItem>[] = [
    {
      key: "class",
      header: t("retention.preview.class"),
      width: proportional(1.1),
      renderCell: (item) => <Text>{t(`retention.classes.${item.evidenceClass}`)}</Text>,
    },
    {
      key: "record",
      header: t("retention.record"),
      width: proportional(1.8),
      renderCell: (item) => <RecordLines item={item} supporting={<TruncatedMachineValue value={item.recordId} />} />,
    },
    {
      key: "retentionDueAt",
      header: t("retention.retentionDue"),
      width: proportional(1),
      renderCell: (item) => <Text hasTabularNumbers><DateText value={item.retentionDueAt} /></Text>,
    },
    {
      key: "blockers",
      header: t("retention.preview.heldBy"),
      width: proportional(2.4),
      renderCell: (item) => <BlockerList blockers={item.blockers} />,
    },
  ];

  const heldNarrowColumns: TableColumn<RetentionHeldItem>[] = [
    {
      key: "record",
      header: t("retention.preview.heldRecord"),
      width: proportional(1),
      renderCell: (item) => (
        <RecordLines
          item={item}
          supporting={(
            <InlineFacts
              items={[
                t(`retention.classes.${item.evidenceClass}`),
                <TruncatedMachineValue key="id" value={item.recordId} as="span" />,
                <Trans ns="workspace-admin" i18nKey="retention.dueDate" components={{ date: <DateText value={item.retentionDueAt} /> }} />,
              ]}
            />
          )}
          body={<NarrowBlockerSummary blockers={item.blockers} />}
        />
      ),
    },
  ];

  return (
    <>
      {isError && (
        <PageFailure
          kind={preview ? "refresh" : "load"}
          announcement="alert"
          headingLevel={2}
          title={t("retention.preview.unavailable")}
          description={preview ? t("retention.preview.last") : t("retention.preview.retry")}
          onRetry={onRetry}
        />
      )}

      {isPending && !preview ? (
        <RegionSkeleton label={t("retention.preview.loading")} rows={4} />
      ) : preview ? (
        <>
          <Region
            title={t("retention.preview.eligible")}
            meta={formatNumber(preview.eligibleCount)}
          >
            {preview.eligible.length === 0 ? (
              <EmptyState
                variant="first-use"
                placement="region"
                hint={t(preview.eligibleCount > 0 ? "retention.preview.unlistedHint" : "retention.preview.emptyHint")}
              >
                {t(preview.eligibleCount > 0 ? "retention.preview.unlisted" : "retention.preview.empty")}
              </EmptyState>
            ) : (
              <RegisterTable
                kind="records"
                aria-label={t("retention.preview.eligibleRecords")}
                aria-busy={isFetching}
                data={preview.eligible}
                idKey={(item) => `${item.evidenceClass}:${item.recordId}`}
                verticalAlign="top"
                columns={eligibleColumns}
                narrowColumns={eligibleNarrowColumns}
              />
            )}
          </Region>

          <Region
            title={t("retention.preview.held")}
            meta={formatNumber(preview.heldCount)}
          >
            {preview.held.length === 0 ? (
              <EmptyState
                variant="first-use"
                placement="region"
                hint={t(preview.heldCount > 0 ? "retention.preview.unlistedHint" : "retention.preview.heldHint")}
              >
                {t(preview.heldCount > 0 ? "retention.preview.unlisted" : "retention.preview.noHeld")}
              </EmptyState>
            ) : (
              <RegisterTable
                kind="records"
                aria-label={t("retention.preview.held")}
                aria-busy={isFetching}
                data={preview.held}
                idKey={(item) => `${item.evidenceClass}:${item.recordId}`}
                verticalAlign="top"
                columns={heldColumns}
                narrowColumns={heldNarrowColumns}
              />
            )}
          </Region>
        </>
      ) : null}
    </>
  );
}
