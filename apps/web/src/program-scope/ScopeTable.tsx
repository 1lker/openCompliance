import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Link } from "@astryxdesign/core/Link";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { scopeHref } from "./route";
import { ScopeDates, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeFilter, type ScopeRegisterEntry } from "./transport";

/** Below 640 px a register row stacks its facts under the title (DESIGN.md 4.3, 4.8). */
const NARROW_QUERY = "(width < 40rem)";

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
    <VStack gap={1}>
      <EntryLink entry={entry} filter={filter} selected={selected} />
      <Text type="supporting" color="secondary">
        {scopeKinds[entry.kind]} · <ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} />
      </Text>
      <ScopeLifecycle entry={entry} />
    </VStack>
  );
}

/** Full-width register table of scope entries; each row title links to its peek URL. */
export default function ScopeTable({ entries, filter, selectedId }: {
  entries: ScopeRegisterEntry[];
  filter: ScopeFilter;
  selectedId: string | null;
}) {
  const narrow = useMediaQuery(NARROW_QUERY);
  const columns: TableColumn<ScopeRegisterEntry>[] = narrow
    ? [
      {
        key: "name",
        header: "Name",
        renderCell: (entry) => (
          <NarrowRow entry={entry} filter={filter} selected={entry.id === selectedId} />
        ),
      },
    ]
    : [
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
    <Table
      aria-label="Scope entries"
      data={entries}
      idKey="id"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
      emptyState={false}
      columns={columns}
    />
  );
}
