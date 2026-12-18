import { useMemo } from "react";
import type { WorkspaceAccess } from "../../api";
import { useGroupFolds } from "../useGroupFolds";
import { RegisterTable, type RegisterTableProps } from "./RegisterTable";
import { RowSection, RowSections } from "./Rows";
import { SelectAllRow } from "./SelectAllRow";
import type { SelectAllState } from "./useBulkSelection";

export type PageGroups<T> = {
  sections: { key: string; rows: T[]; open: boolean }[];
  visible: T[];
  toggle: (key: string, open: boolean) => void;
};

/** Group only the page returned by the server, retaining server order within each group. */
export function usePageGroups<T extends { id: string }>(
  rows: readonly T[],
  keyOf: ((row: T) => string) | undefined,
  { access, list, peekId }: { access: WorkspaceAccess; list: string; peekId: string | null },
): PageGroups<T> {
  const { choices, remember } = useGroupFolds(access, list);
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
    return Array.from(groups, ([key, rows]) => ({
      key,
      rows,
      open: (choices[key] ?? true) || rows.some((row) => row.id === peekId),
    }));
  }, [rows, keyOf, choices, peekId]);
  const visible = useMemo(() => sections.length
    ? sections.flatMap((section) => section.open ? section.rows : [])
    : [...rows], [sections, rows]);
  return { sections, visible, toggle: remember };
}

export function GroupedRegister<T extends Record<string, unknown>>({
  groups, groupLabel, selectAll, ...table
}: RegisterTableProps<T> & {
  groups: PageGroups<T>;
  groupLabel: (row: T) => string;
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
