import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useId, type ReactNode } from "react";
import { RowSection, RowSections } from "../ui/layout";

/** Name each table with both the collection and the visible group label, including any status detail. */
export function DifferenceGroups<Row>({ name, rows, groupKey, label, explanation, children }: {
  name: string;
  rows: readonly Row[];
  groupKey: (row: Row) => string;
  label: (row: Row) => ReactNode;
  explanation?: (row: Row) => string | undefined;
  children: (group: Row[], labelledBy: string) => ReactNode;
}) {
  const id = useId();
  const groups = new Map<string, [Row, ...Row[]]>();
  for (const row of rows) {
    const key = groupKey(row);
    const group = groups.get(key);
    if (group) group.push(row);
    else groups.set(key, [row]);
  }
  return (
    <>
      <VisuallyHidden><Text as="span" id={id}>{name}</Text></VisuallyHidden>
      <RowSections>
        {Array.from(groups, ([key, group], index) => {
          const labelId = `${id}-${index}`;
          return (
            <RowSection key={key} count={group.length} description={explanation?.(group[0])}
              label={<Text as="span" id={labelId} weight="medium">{label(group[0])}</Text>}>
              {children(group, `${id} ${labelId}`)}
            </RowSection>
          );
        })}
      </RowSections>
    </>
  );
}
