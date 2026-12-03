import { Button } from "@astryxdesign/core/Button";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { Ref } from "react";
import { ScopeDates, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeRegisterEntry } from "./transport";

/**
 * Register table of scope entries; the name opens the entry beside the list. The anchor row (the selected entry,
 * or the last one opened) holds the ref that focus returns to.
 */
export default function ScopeTable({ entries, selectedId, anchorId, anchorRef, onSelect }: {
  entries: ScopeRegisterEntry[];
  selectedId: string | null;
  anchorId: string | null;
  anchorRef: Ref<HTMLButtonElement>;
  onSelect: (entry: ScopeRegisterEntry) => void;
}) {
  return (
    <div className="scope-table-scroll">
      <Table
        aria-label="Scope entries"
        data={entries}
        idKey="id"
        density="compact"
        emptyState={false}
        columns={[
          {
            key: "name",
            header: "Name",
            width: proportional(1, { minWidth: 160 }),
            renderCell: (entry) => {
              const selected = entry.id === selectedId;
              return (
                <Button
                  label={entry.name}
                  aria-current={selected ? "true" : undefined}
                  aria-controls={selectedId ? "scope-entry-detail" : undefined}
                  variant={selected ? "secondary" : "ghost"}
                  width="100%"
                  className="scope-trigger"
                  ref={entry.id === anchorId ? anchorRef : undefined}
                  onClick={() => onSelect(entry)}
                >
                  <Text type="label" weight="semibold" display="block">{entry.name}</Text>
                  <Text type="supporting" color="secondary" display="block">{scopeKinds[entry.kind]}</Text>
                </Button>
              );
            },
          },
          {
            key: "status",
            header: "Status",
            width: pixel(150),
            renderCell: (entry) => <ScopeLifecycle entry={entry} />,
          },
          {
            key: "inScopeFrom",
            header: "In scope",
            width: pixel(210),
            renderCell: (entry) => <ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} />,
          },
          {
            key: "linkedControls",
            header: "Linked",
            width: pixel(150),
            renderCell: (entry) => (
              <Text type="supporting" className="scope-counts">
                {entry.linkedControls} {entry.linkedControls === 1 ? "control" : "controls"} · {entry.linkedRisks}{" "}
                {entry.linkedRisks === 1 ? "risk" : "risks"}
              </Text>
            ),
          },
        ]}
      />
    </div>
  );
}
