import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { InlineFacts, ItemLines, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import {
  entityTypeLabel,
  formatDetailText,
  formatFrameworkText,
  reasonCodeLabel,
  sourcePlatformLabels,
} from "./display";
import { frameworkMarkId, isFileContentLink, targetRecordHref } from "./labels";
import type {
  MigrationFindingItem,
  MigrationPreviewPreservedItem,
  MigrationSourceLink,
  MigrationUnresolvedItem,
  SourcePlatform,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";

function MarkedTitle({
  entityType,
  frameworkKey,
  label,
  href,
}: {
  entityType: string;
  frameworkKey: string | null | undefined;
  label: string;
  href?: string;
}) {
  const formatted = formatFrameworkText(label);
  const content = href
    ? <TextLink href={href}>{formatted}</TextLink>
    : <WrittenText weight="semibold">{formatted}</WrittenText>;
  const markId = frameworkMarkId(entityType, frameworkKey);
  return markId ? <Mark kind="framework" id={markId} size="md">{content}</Mark> : content;
}

type FindingRow = (MigrationFindingItem | MigrationUnresolvedItem) & { rowKey: string };

function normalizeSentence(value: string): string {
  return value.trim().replace(/\.+$/, "").toLowerCase();
}

/** Shows the reason label once, appending `detail` only when it adds a fact the label does not carry. */
export function findingReasonText(item: Pick<MigrationFindingItem, "reasonCode" | "detail">): string {
  const summary = reasonCodeLabel(item.reasonCode);
  const detail = formatDetailText(item.detail.trim());
  if (!detail) return summary;
  const normSummary = normalizeSentence(summary);
  const normDetail = normalizeSentence(detail);
  if (!normDetail || normDetail === normSummary) return summary;
  if (normDetail.startsWith(normSummary)) return detail;
  return translate("migrations.reasonDetail", { summary, detail });
}

/** Responsive table for preview finding buckets and report unresolved items (<= 3 layers per entry, zero copy buttons). */
export function FindingsTable({
  items,
  ariaLabel,
  showCategory = false,
  isBusy = false,
  pagination,
}: {
  items: readonly (MigrationFindingItem | MigrationUnresolvedItem)[];
  ariaLabel: string;
  showCategory?: boolean;
  isBusy?: boolean;
  pagination?: ReactNode;
}) {
  const { t } = useTranslation("workspace-admin");
  const wide = !useIsCompact();
  const showSourceIdColumn = !showCategory || wide;
  const rows: FindingRow[] = items.map((item, index) => ({
    ...item,
    rowKey: "id" in item ? item.id : `${item.category}:${item.sourceEntityType}:${item.sourceId}:${item.reasonCode}:${index}`,
  }));

  const narrowColumns: TableColumn<FindingRow>[] = [
    {
      key: "finding",
      header: t("migrations.item"),
      width: proportional(1),
      renderCell: (item) => {
        const title = item.sourceLabel.trim() || entityTypeLabel(item.sourceEntityType);
        return (
          <ItemLines>
            <MarkedTitle entityType={item.sourceEntityType} frameworkKey={item.frameworkKey} label={title} />
            {showCategory ? (
              <LifecycleText
                kind="migration_finding"
                state={item.category}
                detail={item.governingDate
                  ? <>{entityTypeLabel(item.sourceEntityType)} · <DateText value={item.governingDate} /></>
                  : entityTypeLabel(item.sourceEntityType)}
              />
            ) : (
              <InlineFacts
                items={[
                  entityTypeLabel(item.sourceEntityType),
                  item.governingDate
                    ? <DateText key="date" value={item.governingDate} />
                    : <MachineText key="id" type="supporting" color="secondary">{truncateMiddle(item.sourceId)}</MachineText>,
                ]}
              />
            )}
            <WrittenText color="secondary">{findingReasonText(item)}</WrittenText>
          </ItemLines>
        );
      },
    },
  ];

  const columns: TableColumn<FindingRow>[] = [
    {
      key: "item",
      header: t("migrations.item"),
      width: proportional(2),
      renderCell: (item) => {
        const title = item.sourceLabel.trim() || entityTypeLabel(item.sourceEntityType);
        return (
          <ItemLines>
            <MarkedTitle entityType={item.sourceEntityType} frameworkKey={item.frameworkKey} label={title} />
            <InlineFacts
              items={[
                entityTypeLabel(item.sourceEntityType),
                item.governingDate && <DateText key="date" value={item.governingDate} />,
                !showSourceIdColumn && (
                  <MachineText key="id" type="supporting" color="secondary">{truncateMiddle(item.sourceId)}</MachineText>
                ),
              ]}
            />
          </ItemLines>
        );
      },
    },
    ...(showCategory ? [{
      key: "category",
      header: t("migrations.category"),
      width: pixel(152),
      renderCell: (item: FindingRow) => <LifecycleText kind="migration_finding" state={item.category} />,
    }] : []),
    ...(showSourceIdColumn ? [{
      key: "sourceId",
      header: t("migrations.sourceId"),
      width: pixel(156),
      renderCell: (item: FindingRow) => <MachineText>{truncateMiddle(item.sourceId)}</MachineText>,
    }] : []),
    {
      key: "reason",
      header: t("migrations.reason"),
      width: proportional(3),
      renderCell: (item) => <WrittenText>{findingReasonText(item)}</WrittenText>,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={ariaLabel}
      aria-busy={isBusy || undefined}
      data={rows}
      idKey="rowKey"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
    />
  );
}

type PreservedRow = MigrationPreviewPreservedItem & { rowKey: string };

/** Responsive table of records that survive migration during rehearsal preview (<= 3 layers stacked, zero copy buttons). */
export function PreservedRecordsTable({ items }: { items: readonly MigrationPreviewPreservedItem[] }) {
  const { t } = useTranslation("workspace-admin");
  const rows: PreservedRow[] = items.map((item, index) => ({
    ...item,
    rowKey: `${item.sourceEntityType}:${item.sourceId}:${item.sourceVersion ?? ""}:${item.targetEntityType}:${index}`,
  }));

  const narrowColumns: TableColumn<PreservedRow>[] = [
    {
      key: "record",
      header: t("migrations.record"),
      width: proportional(1),
      renderCell: (item) => (
        <ItemLines>
          <MarkedTitle entityType={item.targetEntityType} frameworkKey={item.frameworkKey} label={item.label} />
          <InlineFacts
            items={[
              entityTypeLabel(item.targetEntityType),
              item.sourceCode && <MachineText key="code" type="supporting" color="secondary">{item.sourceCode}</MachineText>,
              item.governingDate && <DateText key="date" value={item.governingDate} />,
              !item.sourceCode && !item.governingDate && (
                <MachineText key="id" type="supporting" color="secondary">{truncateMiddle(item.sourceId)}</MachineText>
              ),
            ]}
          />
          <LifecycleText
            kind="migration_action"
            state={item.action}
            detail={item.detail ? formatDetailText(item.detail) : undefined}
          />
        </ItemLines>
      ),
    },
  ];

  const columns: TableColumn<PreservedRow>[] = [
    {
      key: "record",
      header: t("migrations.record"),
      width: proportional(2),
      renderCell: (item) => (
        <ItemLines>
          <MarkedTitle entityType={item.targetEntityType} frameworkKey={item.frameworkKey} label={item.label} />
          <InlineFacts
            items={[
              entityTypeLabel(item.targetEntityType),
              item.sourceCode && <MachineText key="code" type="supporting" color="secondary">{item.sourceCode}</MachineText>,
              item.governingDate && <DateText key="date" value={item.governingDate} />,
            ]}
          />
        </ItemLines>
      ),
    },
    {
      key: "sourceId",
      header: t("migrations.sourceId"),
      width: pixel(156),
      renderCell: (item) => (
        <TightStack>
          <MachineText>{truncateMiddle(item.sourceId)}</MachineText>
          {item.sourceVersion && <Text type="supporting" color="secondary">{t("migrations.sourceVersion", { version: item.sourceVersion })}</Text>}
        </TightStack>
      ),
    },
    {
      key: "action",
      header: t("migrations.action"),
      width: pixel(132),
      renderCell: (item) => <LifecycleText kind="migration_action" state={item.action} />,
    },
    {
      key: "notes",
      header: t("migrations.details"),
      width: proportional(2),
      renderCell: (item) => (
        item.detail
          ? <WrittenText>{formatDetailText(item.detail)}</WrittenText>
          : <Text color="secondary">{entityTypeLabel(item.sourceEntityType)}</Text>
      ),
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("migrations.records")}
      data={rows}
      idKey="rowKey"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** Responsive table of persisted migrated records linked to their source platform IDs (<= 3 layers stacked, zero copy buttons). */
export function SourceLinksTable({
  links,
  sourcePlatform,
  isBusy = false,
  pagination,
}: {
  links: readonly MigrationSourceLink[];
  sourcePlatform: SourcePlatform;
  isBusy?: boolean;
  pagination?: ReactNode;
}) {
  const { t } = useTranslation("workspace-admin");
  const wide = !useIsCompact();

  function renderRecordTitle(link: MigrationSourceLink) {
    const label = link.sourceLabel.trim() || t("migrations.recordId", { type: entityTypeLabel(link.targetEntityType), id: link.targetId });
    const href = targetRecordHref(link.targetEntityType, link.targetId);
    return <MarkedTitle entityType={link.targetEntityType} frameworkKey={link.frameworkKey} label={label} href={href} />;
  }

  function renderRecordFacts(link: MigrationSourceLink) {
    return (
      <InlineFacts
        items={[
          entityTypeLabel(link.targetEntityType),
          link.sourceCode && <MachineText key="code" type="supporting" color="secondary">{link.sourceCode}</MachineText>,
          link.targetVersionOrRevision && t("migrations.version", { version: link.targetVersionOrRevision }),
        ]}
      />
    );
  }

  const narrowColumns: TableColumn<MigrationSourceLink>[] = [
    {
      key: "record",
      header: t("migrations.migratedRecord"),
      width: proportional(1),
      renderCell: (link) => (
        <ItemLines>
          {renderRecordTitle(link)}
          {renderRecordFacts(link)}
          <LifecycleText
            kind="migration_disposition"
            state={link.disposition}
            detail={<MachineText color="secondary">{truncateMiddle(link.sourceId)}</MachineText>}
          />
        </ItemLines>
      ),
    },
  ];

  const columns: TableColumn<MigrationSourceLink>[] = [
    {
      key: "record",
      header: t("migrations.migratedRecord"),
      width: proportional(2),
      renderCell: (link) => (
        <ItemLines>
          {renderRecordTitle(link)}
          {renderRecordFacts(link)}
        </ItemLines>
      ),
    },
    {
      key: "sourceId",
      header: t("migrations.platformId", { platform: sourcePlatformLabels[sourcePlatform] }),
      width: pixel(192),
      renderCell: (link) => (
        <TightStack>
          <MachineText>{truncateMiddle(link.sourceId)}</MachineText>
          <InlineFacts
            items={[
              entityTypeLabel(link.sourceEntityType),
              link.sourceVersion && t("migrations.shortVersion", { version: link.sourceVersion }),
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "disposition",
      header: t("migrations.result"),
      width: pixel(112),
      renderCell: (link) => <LifecycleText kind="migration_disposition" state={link.disposition} />,
    },
    ...(wide ? [{
      key: "fingerprint",
      header: t("migrations.fingerprint"),
      width: pixel(196),
      renderCell: (link: MigrationSourceLink) => (
        link.contentDigest ? (
          <TightStack>
            <MachineText>{truncateMiddle(link.contentDigest)}</MachineText>
            <Text type="supporting" color="secondary">
              {isFileContentLink(link.targetEntityType, link.sourceEntityType)
                ? t("migrations.filePrint")
                : t("migrations.contentPrint")}
            </Text>
          </TightStack>
        ) : (
          <Text color="secondary">{t("migrations.na")}</Text>
        )
      ),
    }] : []),
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("migrations.migrated")}
      aria-busy={isBusy || undefined}
      data={links}
      idKey="id"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
    />
  );
}
