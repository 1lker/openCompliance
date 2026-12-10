import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { InlineFact, InlineFacts, ItemLines, RegisterTable } from "../ui/layout";
import { scopeHref } from "./route";
import { ScopeDates, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeFilter, type ScopeRegisterEntry } from "./transport";

function EntryLink({ entry, filter, selected }: {
  entry: ScopeRegisterEntry;
  filter: ScopeFilter;
  selected: boolean;
}) {
  return (
    <Link
      href={scopeHref({ filter, entryId: entry.id })}
      hasUnderline
      aria-current={selected ? "true" : undefined}
    >
      {entry.name}
    </Link>
  );
}

function NarrowRow({ entry, filter, selected }: {
  entry: ScopeRegisterEntry;
  filter: ScopeFilter;
  selected: boolean;
}) {
  return (
    <ItemLines
      lead={<EntryLink entry={entry} filter={filter} selected={selected} />}
      supporting={(
        <InlineFacts>
          <InlineFact>{scopeKinds[entry.kind]}</InlineFact>
          <InlineFact><ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} /></InlineFact>
        </InlineFacts>
      )}
    >
      <ScopeLifecycle entry={entry} />
    </ItemLines>
  );
}

/** Full-width register table of scope entries; each row title links to its peek URL. */
export default function ScopeTable({ entries, filter, selectedId, pagination, recentlySavedRowId, onRecentlySavedEnd }: {
  entries: ScopeRegisterEntry[];
  filter: ScopeFilter;
  selectedId: string | null;
  pagination?: ReactNode;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
}) {
  const narrowColumns: TableColumn<ScopeRegisterEntry>[] = [
    {
      key: "name",
      header: "Name",
      renderCell: (entry) => (
        <NarrowRow entry={entry} filter={filter} selected={entry.id === selectedId} />
      ),
    },
  ];

  const columns: TableColumn<ScopeRegisterEntry>[] = [
    {
      key: "name",
      header: "Name",
      width: proportional(3),
      renderCell: (entry) => (
        <EntryLink entry={entry} filter={filter} selected={entry.id === selectedId} />
      ),
    },
    {
      key: "kind",
      header: "Type",
      width: proportional(2),
      renderCell: (entry) => <Text>{scopeKinds[entry.kind]}</Text>,
    },
    {
      key: "inScope",
      header: "In scope",
      width: proportional(3),
      renderCell: (entry) => (
        <Text>
          <ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} />
        </Text>
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(2),
      renderCell: (entry) => <ScopeLifecycle entry={entry} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="Scope entries"
      data={entries}
      idKey="id"
      emptyState={false}
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}
