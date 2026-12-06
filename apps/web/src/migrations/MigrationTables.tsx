import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Mark } from "../ui/marks/Mark";
import { Panel } from "../ui/Panel";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import {
  entityTypeLabel,
  formatDetailText,
  formatFrameworkText,
  frameworkMarkId,
  isFileContentLink,
  reasonCodeLabel,
  sourcePlatformLabels,
  targetRecordHref,
} from "./labels";
import type {
  MigrationFindingItem,
  MigrationPreviewPreservedItem,
  MigrationSourceLink,
  MigrationUnresolvedItem,
  SourcePlatform,
} from "./transport";

/** DESIGN.md 4.8: stacked rows below 640 px, full columns at 1024 px and up. */
export const STACKED_QUERY = "(width < 40rem)";
export const WIDE_QUERY = "(width >= 64rem)";

/** Framed horizontal facts strip (<= 5 items) that stacks cleanly below 640 px. */
export function MigrationFacts({ children }: { children: ReactNode }) {
  const stacked = useMediaQuery(STACKED_QUERY);
  return (
    <Panel layout="padded">
      {stacked
        ? <MetadataList label={{ position: "top" }}>{children}</MetadataList>
        : <MetadataList orientation="horizontal">{children}</MetadataList>}
    </Panel>
  );
}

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
    ? <Link href={href} hasUnderline>{formatted}</Link>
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
  return `${summary}. ${detail}`;
}

/** Responsive table for preview finding buckets and report unresolved items (<= 3 layers per entry, zero copy buttons). */
export function FindingsTable({
  items,
  ariaLabel,
  showCategory = false,
}: {
  items: readonly (MigrationFindingItem | MigrationUnresolvedItem)[];
  ariaLabel: string;
  showCategory?: boolean;
}) {
  const stacked = useMediaQuery(STACKED_QUERY);
  const wide = useMediaQuery(WIDE_QUERY);
  const showSourceIdColumn = !showCategory || wide;
  const rows: FindingRow[] = items.map((item, index) => ({
    ...item,
    rowKey: "id" in item ? item.id : `${item.category}:${item.sourceEntityType}:${item.sourceId}:${item.reasonCode}:${index}`,
  }));

  const columns: TableColumn<FindingRow>[] = stacked ? [
    {
      key: "finding",
      header: "Item",
      width: proportional(1),
      renderCell: (item) => {
        const title = item.sourceLabel.trim() || entityTypeLabel(item.sourceEntityType);
        return (
          <VStack gap={1}>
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
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>{entityTypeLabel(item.sourceEntityType)}</Fact>
                {item.governingDate
                  ? <Fact><DateText value={item.governingDate} /></Fact>
                  : <Fact><span className="oc-machine-text">{truncateMiddle(item.sourceId)}</span></Fact>}
              </Text>
            )}
            <WrittenText type="supporting" color="secondary">{findingReasonText(item)}</WrittenText>
          </VStack>
        );
      },
    },
  ] : [
    {
      key: "item",
      header: "Item",
      width: proportional(2),
      renderCell: (item) => {
        const title = item.sourceLabel.trim() || entityTypeLabel(item.sourceEntityType);
        return (
          <VStack gap={0.5}>
            <MarkedTitle entityType={item.sourceEntityType} frameworkKey={item.frameworkKey} label={title} />
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{entityTypeLabel(item.sourceEntityType)}</Fact>
              {item.governingDate && <Fact><DateText value={item.governingDate} /></Fact>}
              {!showSourceIdColumn && (
                <Fact><span className="oc-machine-text">{truncateMiddle(item.sourceId)}</span></Fact>
              )}
            </Text>
          </VStack>
        );
      },
    },
    ...(showCategory ? [{
      key: "category",
      header: "Category",
      width: pixel(152),
      renderCell: (item: FindingRow) => <LifecycleText kind="migration_finding" state={item.category} />,
    }] : []),
    ...(showSourceIdColumn ? [{
      key: "sourceId",
      header: "Source ID",
      width: pixel(156),
      renderCell: (item: FindingRow) => <Text className="oc-machine-text">{truncateMiddle(item.sourceId)}</Text>,
    }] : []),
    {
      key: "reason",
      header: "Reason",
      width: proportional(3),
      renderCell: (item) => <WrittenText>{findingReasonText(item)}</WrittenText>,
    },
  ];

  return (
    <VStack className="oc-whole-times">
      <Table
        aria-label={ariaLabel}
        data={rows}
        idKey="rowKey"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="top"
        columns={columns}
      />
    </VStack>
  );
}

type PreservedRow = MigrationPreviewPreservedItem & { rowKey: string };

/** Responsive table of records that survive migration during rehearsal preview (<= 3 layers stacked, zero copy buttons). */
export function PreservedRecordsTable({ items }: { items: readonly MigrationPreviewPreservedItem[] }) {
  const stacked = useMediaQuery(STACKED_QUERY);
  const rows: PreservedRow[] = items.map((item, index) => ({
    ...item,
    rowKey: `${item.sourceEntityType}:${item.sourceId}:${item.sourceVersion ?? ""}:${item.targetEntityType}:${index}`,
  }));

  const columns: TableColumn<PreservedRow>[] = stacked ? [
    {
      key: "record",
      header: "Record",
      width: proportional(1),
      renderCell: (item) => (
        <VStack gap={1}>
          <MarkedTitle entityType={item.targetEntityType} frameworkKey={item.frameworkKey} label={item.label} />
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{entityTypeLabel(item.targetEntityType)}</Fact>
            {item.sourceCode && <Fact><span className="oc-machine-text">{item.sourceCode}</span></Fact>}
            {item.governingDate && <Fact><DateText value={item.governingDate} /></Fact>}
            {!item.sourceCode && !item.governingDate && (
              <Fact><span className="oc-machine-text">{truncateMiddle(item.sourceId)}</span></Fact>
            )}
          </Text>
          <LifecycleText
            kind="migration_action"
            state={item.action}
            detail={item.detail ? formatDetailText(item.detail) : undefined}
          />
        </VStack>
      ),
    },
  ] : [
    {
      key: "record",
      header: "Record",
      width: proportional(2),
      renderCell: (item) => (
        <VStack gap={0.5}>
          <MarkedTitle entityType={item.targetEntityType} frameworkKey={item.frameworkKey} label={item.label} />
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{entityTypeLabel(item.targetEntityType)}</Fact>
            {item.sourceCode && <Fact><span className="oc-machine-text">{item.sourceCode}</span></Fact>}
            {item.governingDate && <Fact><DateText value={item.governingDate} /></Fact>}
          </Text>
        </VStack>
      ),
    },
    {
      key: "sourceId",
      header: "Source ID",
      width: pixel(156),
      renderCell: (item) => (
        <VStack gap={0.5}>
          <Text className="oc-machine-text">{truncateMiddle(item.sourceId)}</Text>
          {item.sourceVersion && <Text type="supporting" color="secondary">Source v{item.sourceVersion}</Text>}
        </VStack>
      ),
    },
    {
      key: "action",
      header: "Action",
      width: pixel(132),
      renderCell: (item) => <LifecycleText kind="migration_action" state={item.action} />,
    },
    {
      key: "notes",
      header: "Details",
      width: proportional(2),
      renderCell: (item) => (
        item.detail
          ? <WrittenText>{formatDetailText(item.detail)}</WrittenText>
          : <Text color="secondary">{entityTypeLabel(item.sourceEntityType)}</Text>
      ),
    },
  ];

  return (
    <VStack className="oc-whole-times">
      <Table
        aria-label="Preserved records"
        data={rows}
        idKey="rowKey"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="top"
        columns={columns}
      />
    </VStack>
  );
}

/** Responsive table of persisted migrated records linked to their source platform IDs (<= 3 layers stacked, zero copy buttons). */
export function SourceLinksTable({
  links,
  sourcePlatform,
}: {
  links: readonly MigrationSourceLink[];
  sourcePlatform: SourcePlatform;
}) {
  const stacked = useMediaQuery(STACKED_QUERY);
  const wide = useMediaQuery(WIDE_QUERY);

  function renderRecordTitle(link: MigrationSourceLink) {
    const label = link.sourceLabel.trim() || `${entityTypeLabel(link.targetEntityType)} #${link.targetId}`;
    const href = targetRecordHref(link.targetEntityType, link.targetId);
    return <MarkedTitle entityType={link.targetEntityType} frameworkKey={link.frameworkKey} label={label} href={href} />;
  }

  function renderRecordFacts(link: MigrationSourceLink) {
    return (
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact>{entityTypeLabel(link.targetEntityType)}</Fact>
        {link.sourceCode && <Fact><span className="oc-machine-text">{link.sourceCode}</span></Fact>}
        {link.targetVersionOrRevision && <Fact>Version {link.targetVersionOrRevision}</Fact>}
      </Text>
    );
  }

  const columns: TableColumn<MigrationSourceLink>[] = stacked ? [
    {
      key: "record",
      header: "Migrated record",
      width: proportional(1),
      renderCell: (link) => (
        <VStack gap={1}>
          {renderRecordTitle(link)}
          {renderRecordFacts(link)}
          <LifecycleText
            kind="migration_disposition"
            state={link.disposition}
            detail={<span className="oc-machine-text">{truncateMiddle(link.sourceId)}</span>}
          />
        </VStack>
      ),
    },
  ] : [
    {
      key: "record",
      header: "Migrated record",
      width: proportional(2),
      renderCell: (link) => (
        <VStack gap={0.5}>
          {renderRecordTitle(link)}
          {renderRecordFacts(link)}
        </VStack>
      ),
    },
    {
      key: "sourceId",
      header: `${sourcePlatformLabels[sourcePlatform]} source ID`,
      width: pixel(192),
      renderCell: (link) => (
        <VStack gap={0.5}>
          <Text className="oc-machine-text">{truncateMiddle(link.sourceId)}</Text>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{entityTypeLabel(link.sourceEntityType)}</Fact>
            {link.sourceVersion && <Fact>v{link.sourceVersion}</Fact>}
          </Text>
        </VStack>
      ),
    },
    {
      key: "disposition",
      header: "Result",
      width: pixel(112),
      renderCell: (link) => <LifecycleText kind="migration_disposition" state={link.disposition} />,
    },
    ...(wide ? [{
      key: "fingerprint",
      header: "Fingerprint",
      width: pixel(196),
      renderCell: (link: MigrationSourceLink) => (
        link.contentDigest ? (
          <VStack gap={0.5}>
            <Text className="oc-machine-text">{truncateMiddle(link.contentDigest)}</Text>
            <Text type="supporting" color="secondary">
              {isFileContentLink(link.targetEntityType, link.sourceEntityType)
                ? "File fingerprint"
                : "Content fingerprint"}
            </Text>
          </VStack>
        ) : (
          <Text color="secondary">Not applicable</Text>
        )
      ),
    }] : []),
  ];

  return (
    <VStack className="oc-whole-times">
      <Table
        aria-label="Migrated records"
        data={[...links]}
        idKey="id"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="top"
        columns={columns}
      />
    </VStack>
  );
}
