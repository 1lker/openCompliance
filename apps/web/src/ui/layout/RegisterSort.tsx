import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { TableHeaderCell, type TablePlugin } from "@astryxdesign/core/Table";
import type { ReactNode } from "react";

type Header = {
  label: string;
  direction?: "ascending" | "descending";
  toggle: () => void;
};

export type RegisterSort = {
  title?: Header;
  fact?: Header & { key: string };
};

/** Resolve the next menu value from the URL on every render, including back/forward navigation. */
export function sortHeader<V extends string>(
  value: V, onChange: (next: V) => void, label: string, ascending: NoInfer<V>, descending: NoInfer<V>,
): Header {
  return {
    label,
    direction: value === ascending ? "ascending" : value === descending ? "descending" : undefined,
    toggle: () => onChange(value === ascending ? descending : ascending),
  };
}

function SortButton({ header }: { header: Header }) {
  const icon = header.direction === "ascending" ? "arrowUp" : header.direction === "descending" ? "arrowDown" : "arrowsUpDown";
  return (
    <Button
      size="sm"
      variant="ghost"
      label={header.label}
      endContent={<Icon icon={icon} size="sm" color="inherit" />}
      onClick={header.toggle}
    />
  );
}

// RowSummary keeps the record in one cell. Span it across the two real headers so selection,
// the row link and the stacked layout all keep their original cell.
export function registerSortPlugin<T extends Record<string, unknown>>(
  { title, fact }: RegisterSort, selectionKey: string, selectAll: ReactNode,
): TablePlugin<T> {
  return {
    rowModel: "flat",
    transformHeaderCell(props, column) {
      if (column.key === selectionKey) return props;
      return {
        ...props,
        htmlProps: { ...props.htmlProps, "aria-sort": title?.direction },
        content: (
          <span className="oc-register-sort">
            {title ? <SortButton header={title} /> : props.content}
            {selectAll}
          </span>
        ),
      };
    },
    transformHeaderRow(props) {
      if (!fact) return props;
      return {
        ...props,
        children: (
          <>
            {props.children}
            <TableHeaderCell scope="col" aria-sort={fact.direction} data-oc-sort-fact={fact.key}>
              <span className="oc-register-sort"><SortButton header={fact} /></span>
            </TableHeaderCell>
          </>
        ),
      };
    },
    transformBodyCell(props, column) {
      if (!fact || column.key === selectionKey) return props;
      return { ...props, htmlProps: { ...props.htmlProps, colSpan: 2 } };
    },
  };
}

/** Match the fact's actual position after optional columns, selection and wrapping are resolved. */
export function alignSortHeader(container: HTMLElement) {
  const header = container.querySelector<HTMLElement>("th[data-oc-sort-fact]");
  if (!header) return;
  const fact = container.querySelector<HTMLElement>(`tbody [data-oc-fact="${header.dataset.ocSortFact}"]`);
  const width = fact ? header.getBoundingClientRect().right - fact.getBoundingClientRect().left : 0;
  header.style.width = width > 0 ? `${width}px` : "";
}
