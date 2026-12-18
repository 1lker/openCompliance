import { useMemo, useState } from "react";
import { RegisterTable, type RegisterTableProps } from "./RegisterTable";
import { type GroupAddAction, RowSection, RowSections } from "./Rows";
import { SelectAllRow } from "./SelectAllRow";
import type { SelectAllState } from "./useBulkSelection";

export type PageGroups<T> = {
  sections: { key: string; rows: T[]; open: boolean }[];
  visible: T[];
  toggle: (key: string, open: boolean) => void;
};

/** Group only the page returned by the server, retaining server order within each group. */
export function usePageGroups<T>(rows: readonly T[], keyOf: ((row: T) => string) | undefined): PageGroups<T> {
  const [folded, setFolded] = useState<Set<string>>(() => new Set());
  const sections = useMemo(() => {
    const groups = new Map<string, T[]>();
    if (keyOf) {
      for (const row of rows) {
        const key = keyOf(row);
        const group = groups.get(key);
        if (group) group.push(row);
        else groups.set(key, [row]);
      }
    }
    return Array.from(groups, ([key, rows]) => ({ key, rows, open: !folded.has(key) }));
  }, [rows, keyOf, folded]);
  const visible = useMemo(() => sections.length
    ? sections.flatMap((section) => section.open ? section.rows : [])
    : [...rows], [sections, rows]);
  return {
    sections,
    visible,
    toggle: (key, open) => setFolded((previous) => {
      const next = new Set(previous);
      if (open) next.delete(key);
      else next.add(key);
      return next;
    }),
  };
}

export function GroupedRegister<T extends Record<string, unknown>>({
  groups, groupLabel, groupAdd, selectAll, ...table
}: RegisterTableProps<T> & {
  groups: PageGroups<T>;
  groupLabel: (row: T) => string;
  groupAdd?: (row: T, label: string) => GroupAddAction | undefined;
  selectAll?: SelectAllState;
}) {
  if (!groups.sections.length) return <RegisterTable {...table} />;
  const first = groups.sections.find((section) => section.open);
  return (
    <>
      {selectAll && first && <SelectAllRow selectAll={selectAll} />}
      <RowSections>
        {groups.sections.map((section) => {
          const label = groupLabel(section.rows[0]!);
          return (
            <RowSection
              key={section.key}
              label={label}
              add={groupAdd?.(section.rows[0]!, label)}
              count={section.rows.length}
              isOpen={section.open}
              onOpenChange={(open) => groups.toggle(section.key, open)}
            >
              <RegisterTable
                {...table}
                aria-label={label}
                data={section.rows}
                tableRef={section === first ? table.tableRef : undefined}
                hasSelectAll={false}
                pagination={undefined}
              />
            </RowSection>
          );
        })}
      </RowSections>
      {table.pagination}
    </>
  );
}
