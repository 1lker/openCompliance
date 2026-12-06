import { Link } from "@astryxdesign/core/Link";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { Fact } from "../ui/Fact";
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
    <VStack gap={1}>
      <EntryLink entry={entry} filter={filter} selected={selected} />
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact>{scopeKinds[entry.kind]}</Fact>
        <Fact><ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} /></Fact>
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
  const narrow = useIsNarrow();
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
