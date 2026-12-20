import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { TableHeaderCell, type TablePlugin } from "@astryxdesign/core/Table";

type Header = {
  label: string;
  direction?: "ascending" | "descending";
  toggle?: () => void;
};

export type RegisterSort = {
  title?: Header;
  facts: (Header & { key: string })[];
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
  if (!header.toggle) return <span className="oc-register-fact-label">{header.label}</span>;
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

// RowSummary keeps the record in one cell. Span it across the real headers so selection,
// the row link and the stacked layout all keep their original cell.
export function registerSortPlugin<T extends Record<string, unknown>>(
  sort: RegisterSort, inColumns: boolean, selectionKey: string,
): TablePlugin<T> {
  // Stacked rows have room for two buttons. When both are facts, use the title slot for the first.
  const compact = !inColumns && !sort.title && sort.facts.length > 1;
  const title = compact ? sort.facts[0] : sort.title;
  const facts = compact ? sort.facts.slice(1) : sort.facts;
  return {
    rowModel: "flat",
    transformHeaderCell(props, column) {
      if (column.key === selectionKey) return props;
      return {
        ...props,
        htmlProps: {
          ...props.htmlProps,
          style: { ...props.htmlProps.style, width: "auto" },
          "aria-sort": title?.direction,
        },
        content: (
          <span className="oc-register-sort">
            {title ? <SortButton header={title} /> : props.content}
          </span>
        ),
      };
    },
    transformHeaderRow(props) {
      if (!facts.length) return props;
      return {
        ...props,
        children: (
          <>
            {props.children}
            {facts.map((fact) => (
              <TableHeaderCell key={fact.key} scope="col" aria-sort={fact.direction} data-oc-sort-fact={fact.key}>
                <span className="oc-register-sort"><SortButton header={fact} /></span>
              </TableHeaderCell>
            ))}
          </>
        ),
      };
    },
    transformBodyCell(props, column) {
      if (!facts.length || column.key === selectionKey) return props;
      return { ...props, htmlProps: { ...props.htmlProps, colSpan: 1 + facts.length } };
    },
  };
}

/** Match the fact's actual position after optional columns, selection and wrapping are resolved. */
export function alignSortHeader(container: HTMLElement) {
  const headers = container.querySelectorAll<HTMLElement>("th[data-oc-sort-fact]");
  const positions = Array.from(headers, (header) => {
    const fact = container.querySelector<HTMLElement>(`tbody [data-oc-fact="${header.dataset.ocSortFact}"]`);
    return fact?.getBoundingClientRect().left;
  });
  const right = headers[headers.length - 1]?.getBoundingClientRect().right;
  headers.forEach((header, index) => {
    const left = positions[index];
    const end = positions[index + 1] ?? right;
    header.style.width = left !== undefined && end !== undefined && end > left ? `${end - left}px` : "";
  });
}
