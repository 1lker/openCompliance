import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { Table, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import "../ui.css";

export type RegisterTableKind = "records" | "log";

export type RegisterTableProps<T extends Record<string, unknown>> = {
  /**
   * Density and in-row control size (LAYOUT-SPEC §3 and §5):
   * - `"records"` (default): `density="balanced"`, controls at default (md) size.
   * - `"log"`: `density="compact"`, in-row controls `size="sm"` for logs and run histories.
   */
  kind?: RegisterTableKind;
  data: readonly T[];
  columns: TableColumn<T>[];
  /** Optional stacked single-column layout shown automatically below 640 px (DESIGN 4.3, LAYOUT-SPEC §6). */
  narrowColumns?: TableColumn<T>[];
  idKey: (keyof T & string) | ((item: T) => string | number);
  plugins?: Record<string, TablePlugin<T>>;
  rowIndexStart?: number;
  rowCount?: number;
  emptyState?: ReactNode | false;
  verticalAlign?: "middle" | "top" | "bottom";
  textOverflow?: "wrap" | "truncate";
  isStriped?: boolean;
  hasHover?: boolean;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-busy"?: boolean;
  /** Optional Pagination rendered directly under the table. */
  pagination?: ReactNode;
};

/**
 * Shared register and log table (LAYOUT-SPEC §1, §2, §3 and §5, DESIGN 5.1).
 * Owns `dividers="rows"`, `hasHover`, `density` (by `kind`), and in-row control size via `SizeProvider`.
 * Bleeds to `LayoutContent padding={6}` and returns it to the first and last cells so text sits on the content line.
 */
export function RegisterTable<T extends Record<string, unknown>>({
  kind = "records",
  data,
  columns,
  narrowColumns,
  idKey,
  plugins,
  rowIndexStart,
  rowCount,
  emptyState,
  verticalAlign = "middle",
  textOverflow,
  isStriped,
  hasHover = true,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "aria-busy": ariaBusy,
  pagination,
}: RegisterTableProps<T>) {
  const narrow = useIsNarrow();
  const activeColumns = narrow && narrowColumns ? narrowColumns : columns;
  const density = kind === "log" ? "compact" : "balanced";
  const controlSize = kind === "log" ? "sm" : null;

  const table = (
    <SizeProvider value={controlSize}>
      <div className="oc-whole-times">
        <Table<T>
          aria-label={ariaLabel}
          aria-labelledby={ariaLabelledBy}
          aria-busy={ariaBusy}
          data={[...data]}
          columns={activeColumns}
          idKey={idKey}
          density={density}
          dividers="rows"
          hasHover={hasHover}
          verticalAlign={verticalAlign}
          textOverflow={textOverflow}
          isStriped={isStriped}
          plugins={plugins}
          rowIndexStart={rowIndexStart}
          rowCount={rowCount}
          emptyState={emptyState}
        />
      </div>
    </SizeProvider>
  );

  if (!pagination) return table;

  return (
    <VStack gap={4}>
      {table}
      {pagination}
    </VStack>
  );
}
