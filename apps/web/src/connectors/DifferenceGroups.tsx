import type { ReactNode } from "react";
import { RowSection, RowSections } from "../ui/layout";

/** Keep the source order within each group. The region owns the total, even for a partial list. */
export function DifferenceGroups<Row>({ rows, groupKey, label, explanation, children }: {
  rows: readonly Row[];
  groupKey: (row: Row) => string;
  label: (row: Row) => ReactNode;
  explanation?: (row: Row) => ReactNode;
  children: (group: Row[]) => ReactNode;
}) {
  const groups = new Map<string, [Row, ...Row[]]>();
  for (const row of rows) {
    const key = groupKey(row);
    const group = groups.get(key);
    if (group) group.push(row);
    else groups.set(key, [row]);
  }
  return (
    <RowSections>
      {Array.from(groups, ([key, group]) => (
        <RowSection key={key} label={label(group[0])}>
          {explanation?.(group[0])}
          {children(group)}
        </RowSection>
      ))}
    </RowSections>
  );
}
