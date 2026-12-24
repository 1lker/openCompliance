import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { TableHeaderCell, type TablePlugin } from "@astryxdesign/core/Table";

/** The room between two sort buttons that follow each other, `--spacing-4`; the next one's pill reaches back into it. */
const SORT_BUTTON_GAP_PX = 16;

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

/** Where a fact starts in the rows, or undefined when it starts somewhere else from row to row and so has no column. */
function columnStart(container: HTMLElement, key: string | undefined): number | undefined {
  const starts = Array.from(
    container.querySelectorAll<HTMLElement>(`tbody [data-oc-fact="${key}"]`),
    (fact) => Math.round(fact.getBoundingClientRect().left),
  );
  return starts.length > 0 && starts.every((start) => start === starts[0]) ? starts[0] : undefined;
}

/**
 * Match the fact's actual position after optional columns, selection and wrapping are resolved. Where rows of two lines
 * give a fact no column to stand over, the sort buttons follow each other from the start of the row.
 */
export function alignSortHeader(container: HTMLElement, inColumns: boolean) {
  const headers = Array.from(container.querySelectorAll<HTMLElement>("th[data-oc-sort-fact]"));
  const title = headers[0]?.previousElementSibling;
  if (!(title instanceof HTMLElement)) return;
  const row = [title, ...headers];
  row.forEach((header) => { header.style.width = "auto"; });
  // Measured at the headings' even widths, before any of them is narrowed.
  const buttonEnd = (header: HTMLElement) => {
    const button = header.querySelector<HTMLElement>(".oc-register-sort > *");
    if (button) return button.getBoundingClientRect().right;
    // A heading that does not sort is text in a box as wide as the cell, so the text itself is measured.
    const text = document.createRange();
    text.selectNodeContents(header.querySelector(".oc-register-sort") ?? header);
    return text.getBoundingClientRect().right;
  };
  const titleEnd = buttonEnd(title);
  const widths = row.map((header) => buttonEnd(header) - header.getBoundingClientRect().left
    + parseFloat(getComputedStyle(header).paddingInlineEnd) + SORT_BUTTON_GAP_PX);
  const positions = headers.map((header) => inColumns
    ? container.querySelector<HTMLElement>(`tbody [data-oc-fact="${header.dataset.ocSortFact}"]`)?.getBoundingClientRect().left
    : columnStart(container, header.dataset.ocSortFact));
  if (!inColumns && (positions[0] === undefined || positions[0] < titleEnd)) {
    // The table's fixed layout gives the last heading what the others leave.
    row.slice(0, -1).forEach((header, index) => { header.style.width = `${widths[index]}px`; });
    return;
  }
  const right = headers[headers.length - 1]?.getBoundingClientRect().right;
  headers.forEach((header, index) => {
    const left = positions[index];
    const end = positions[index + 1] ?? right;
    header.style.width = left !== undefined && end !== undefined && end > left ? `${end - left}px` : "";
  });
}
