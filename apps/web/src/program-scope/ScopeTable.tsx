import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { InlineFact, InlineFacts, ItemLines, RegisterTable } from "../ui/layout";
import { scopeHref } from "./route";
import { ScopeDates, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeFilter, type ScopeRegisterEntry } from "./transport";

function EntryLink({ entry, filter, query, selected }: {
  entry: ScopeRegisterEntry;
  filter: ScopeFilter;
  query: string;
  selected: boolean;
}) {
  return (
    <Link
      color="inherit"
      href={scopeHref({ filter, query, entryId: entry.id })}
      aria-current={selected ? "true" : undefined}
    >
      {entry.name}
    </Link>
  );
}

function NarrowRow({ entry, filter, query, selected }: {
  entry: ScopeRegisterEntry;
  filter: ScopeFilter;
  query: string;
  selected: boolean;
}) {
  return (
    <ItemLines
      lead={<EntryLink entry={entry} filter={filter} query={query} selected={selected} />}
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
export default function ScopeTable({ entries, filter, query, selectedId, pagination, recentlySavedRowId, onRecentlySavedEnd }: {
  entries: ScopeRegisterEntry[];
  filter: ScopeFilter;
  query: string;
  selectedId: string | null;
  pagination?: ReactNode;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const narrowColumns: TableColumn<ScopeRegisterEntry>[] = [
    {
      key: "name",
      header: t("scope.name"),
      renderCell: (entry) => (
        <NarrowRow entry={entry} filter={filter} query={query} selected={entry.id === selectedId} />
      ),
    },
  ];

  const columns: TableColumn<ScopeRegisterEntry>[] = [
    {
      key: "name",
      header: t("scope.name"),
      width: proportional(3),
      renderCell: (entry) => (
        <EntryLink entry={entry} filter={filter} query={query} selected={entry.id === selectedId} />
      ),
    },
    {
      key: "kind",
      header: t("scope.type"),
      width: proportional(2),
      renderCell: (entry) => <Text>{scopeKinds[entry.kind]}</Text>,
    },
    {
      key: "inScope",
      header: t("scope.inScope"),
      width: proportional(3),
      renderCell: (entry) => (
        <Text>
          <ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} />
        </Text>
      ),
    },
    {
      key: "status",
      header: t("scope.status"),
      width: proportional(2),
      renderCell: (entry) => <ScopeLifecycle entry={entry} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("scope.entries")}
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
