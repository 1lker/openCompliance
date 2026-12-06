import { useMediaQuery } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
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
  reasonCodeLabel,
  targetRecordHref,
} from "./labels";
import type {
  MigrationFindingItem,
  MigrationPreviewPreservedItem,
  MigrationSourceLink,
  MigrationUnresolvedItem,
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
  label,
  detail,
  href,
}: {
  entityType: string;
  label: string;
  detail?: string | null;
  href?: string;
}) {
  const formatted = formatFrameworkText(label);
  const content = href
    ? <Link href={href} hasUnderline>{formatted}</Link>
    : <WrittenText weight="semibold">{formatted}</WrittenText>;
  const markId = frameworkMarkId(entityType, label, detail);
  return markId ? <Mark kind="framework" id={markId} size="md">{content}</Mark> : content;
}

type FindingRow = (MigrationFindingItem | MigrationUnresolvedItem) & { rowKey: string };

function findingReasonText(item: Pick<MigrationFindingItem, "reasonCode" | "detail">): string {
  const summary = reasonCodeLabel(item.reasonCode);
  const detail = formatDetailText(item.detail.trim());
  if (!detail || detail.toLowerCase() === summary.toLowerCase()) return summary;
  return `${summary} — ${detail}`;
}

/** Responsive table for preview finding buckets and report unresolved items (<= 3 layers per entry). */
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
        const title = item.sourceLabel ?? entityTypeLabel(item.sourceEntityType);
        const facts = (
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{entityTypeLabel(item.sourceEntityType)}</Fact>
            {item.governingDate && <Fact><DateText value={item.governingDate} /></Fact>}
            <Fact><span className="oc-machine-text">{truncateMiddle(item.sourceId)}</span></Fact>
          </Text>
        );
        return (
          <VStack gap={1}>
            <MarkedTitle entityType={item.sourceEntityType} label={title} detail={item.detail} />
            {showCategory ? (
              <HStack gap={2} wrap="wrap" vAlign="center">
                <LifecycleText kind="migration_finding" state={item.category} />
                {facts}
              </HStack>
            ) : facts}
            <Text type="supporting" color="secondary">{findingReasonText(item)}</Text>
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
        const title = item.sourceLabel ?? entityTypeLabel(item.sourceEntityType);
        return (
          <VStack gap={0.5}>
            <MarkedTitle entityType={item.sourceEntityType} label={title} detail={item.detail} />
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{entityTypeLabel(item.sourceEntityType)}</Fact>
              {item.governingDate && <Fact><DateText value={item.governingDate} /></Fact>}
            </Text>
          </VStack>
        );
      },
    },
    ...(showCategory ? [{
      key: "category",
      header: "Category",
      width: pixel(160),
      renderCell: (item: FindingRow) => <LifecycleText kind="migration_finding" state={item.category} />,
    }] : []),
    {
      key: "sourceId",
      header: "Source ID",
      width: pixel(172),
      renderCell: (item) => <Identifier value={item.sourceId} label="source ID" />,
    },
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

/** Responsive table of records that survive migration during rehearsal preview (<= 3 layers stacked). */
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
          <MarkedTitle entityType={item.targetEntityType} label={item.label} detail={item.detail} />
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{entityTypeLabel(item.targetEntityType)}</Fact>
            {item.sourceCode && <Fact><span className="oc-machine-text">{item.sourceCode}</span></Fact>}
            {item.governingDate && <Fact><DateText value={item.governingDate} /></Fact>}
            <Fact><span className="oc-machine-text">{truncateMiddle(item.sourceId)}</span></Fact>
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
          <MarkedTitle entityType={item.targetEntityType} label={item.label} detail={item.detail} />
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
      width: pixel(172),
      renderCell: (item) => (
        <VStack gap={0.5}>
          <Identifier value={item.sourceId} label="source ID" />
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

/** Responsive table of persisted migrated records linked to their CISO Assistant source IDs (<= 3 layers stacked). */
export function SourceLinksTable({ links }: { links: readonly MigrationSourceLink[] }) {
  const stacked = useMediaQuery(STACKED_QUERY);
  const wide = useMediaQuery(WIDE_QUERY);

  function renderRecordTitle(link: MigrationSourceLink) {
    const label = link.sourceLabel?.trim() || `${entityTypeLabel(link.targetEntityType)} #${link.targetId}`;
    const href = targetRecordHref(link.targetEntityType, link.targetId);
    return <MarkedTitle entityType={link.targetEntityType} label={label} href={href} />;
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
          <HStack gap={2} wrap="wrap" vAlign="center">
            <LifecycleText kind="migration_disposition" state={link.disposition} />
            <Identifier value={link.sourceId} label="source ID" />
          </HStack>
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
      header: "CISO Assistant source ID",
      width: pixel(180),
      renderCell: (link) => (
        <VStack gap={0.5}>
          <Identifier value={link.sourceId} label="source ID" />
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
      width: pixel(228),
      renderCell: (link: MigrationSourceLink) => (
        link.contentDigest
          ? <Identifier value={link.contentDigest} label="file fingerprint" />
          : <Text color="secondary">Not a file</Text>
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
