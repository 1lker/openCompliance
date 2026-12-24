import { useCallback, useMemo, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../../api";
import { RegisterTable, type RegisterTableProps } from "./RegisterTable";
import { type GroupAddAction, RowSection, RowSections } from "./Rows";
import { SelectAllRow } from "./SelectAllRow";
import type { SelectAllState } from "./useBulkSelection";

export type PageGroups<T> = {
  sections: { key: string; rows: T[]; open: boolean }[];
  visible: T[];
  toggle: (key: string, open: boolean) => void;
};

type Choices = Readonly<Record<string, boolean>>;

function readChoices(key: string): Choices {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(key) ?? "{}");
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return Object.fromEntries(Object.entries(value).filter(([, open]) => typeof open === "boolean"));
    }
  } catch {
    // Storage can be blocked, or contain a damaged preference.
  }
  return {};
}

/**
 * Lists with their own section order and totals use groupOpen and toggle directly.
 * For a server page, also group its rows in order and expose only open rows to selection and peek.
 */
export function usePageGroups<T extends { id: string }>(
  { workspaceId, memberId }: Pick<WorkspaceAccess, "workspaceId" | "memberId">,
  list: string,
  page?: { rows: readonly T[]; keyOf: ((row: T) => string) | undefined; peekId: string | null },
) {
  const key = `open-compliance.groups:${JSON.stringify([workspaceId, memberId, list])}`;
  const [state, setState] = useState(() => ({ key, choices: readChoices(key) }));
  if (state.key !== key) setState({ key, choices: readChoices(key) });

  const setOpen = useCallback((group: string, open: boolean) => {
    setState((current) => current.key === key ? { key, choices: { ...current.choices, [group]: open } } : current);
  }, [key]);

  const toggle = useCallback((group: string, open: boolean) => {
    setOpen(group, open);
    try {
      localStorage.setItem(key, JSON.stringify({ ...readChoices(key), [group]: open }));
    } catch {
      // Keep the in-memory choice even when storage is full or disabled.
    }
  }, [key, setOpen]);

  // Only explicit toggles are durable. Revealing a linked row leaves the saved choice alone.
  const groupOpen = useCallback((group: string, startsOpen = true) =>
    state.choices[group] ?? startsOpen, [state.choices]);

  const { rows, keyOf, peekId } = page ?? {};
  const sections = useMemo(() => {
    const groups = new Map<string, T[]>();
    if (rows && keyOf) {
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
      open: groupOpen(key) || rows.some((row) => row.id === peekId),
    }));
  }, [rows, keyOf, groupOpen, peekId]);
  const visible = useMemo(() => sections.length
    ? sections.flatMap((section) => section.open ? section.rows : [])
    : [...(rows ?? [])], [sections, rows]);
  return { sections, visible, toggle, groupOpen, setOpen };
}

export function GroupedRegister<T extends Record<string, unknown>>({
  groups, groupLabel, groupMark, groupAdd, selectAll, ...table
}: RegisterTableProps<T> & {
  groups: PageGroups<T>;
  groupLabel: (row: T) => string;
  /** The group's state before its name (`GroupMark`). */
  groupMark?: (row: T) => ReactNode;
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
              mark={groupMark?.(section.rows[0]!)}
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
                // The column header is said once, above the first open group, as Linear does.
                sortHeaders={section === first ? table.sortHeaders : undefined}
                factHeaders={section === first ? table.factHeaders : undefined}
                factNames={table.factHeaders}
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
