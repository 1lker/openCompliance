/**
 * PREVIEW ONLY (facet filter, shadcn catalog item 01). The controls API takes one framework and one owner per
 * request and sends no per-value counts. Until it accepts several values and returns facet counts, this file
 * reads each chosen value on its own, joins the rows, and asks once per value for the count beside it.
 * A real build replaces both with one request (`framework=1&framework=2`, plus `facets` in the response).
 */
import { useQueries } from "@tanstack/react-query";
import { sessionScopeKey } from "../data/queryClient";
import type { WorkspaceAccess } from "../api";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { splitFacetValues } from "./registerRoute";
import type { Control, ControlListFilters, ControlPage } from "./transport";

/** True when a filter holds more than one value and the API cannot read it in one request. */
export function needsFacetJoin(filters: ControlListFilters): boolean {
  return splitFacetValues(filters.framework).length > 1 || splitFacetValues(filters.owner).length > 1;
}

function reviewDate(control: Control): string {
  return control.reviewDueOn ?? control.nextReviewOn;
}

function compareControls(sort: ControlListFilters["sort"]) {
  return (left: Control, right: Control): number => {
    switch (sort) {
      case "title_asc": return left.title.localeCompare(right.title);
      case "title_desc": return right.title.localeCompare(left.title);
      case "newest": return right.createdAt.localeCompare(left.createdAt);
      case "next_review_desc": return reviewDate(right).localeCompare(reviewDate(left)) || left.title.localeCompare(right.title);
      default: return reviewDate(left).localeCompare(reviewDate(right)) || left.title.localeCompare(right.title);
    }
  };
}

/** Reads every page of every chosen framework × owner pair, joins them, and returns the asked page. */
export async function listControlsAcrossFacetValues(
  filters: ControlListFilters,
  readPage: (filters: ControlListFilters) => Promise<ControlPage>,
): Promise<ControlPage> {
  const frameworks = splitFacetValues(filters.framework);
  const owners = splitFacetValues(filters.owner);
  const pairs = (frameworks.length ? frameworks : [undefined]).flatMap((framework) =>
    (owners.length ? owners : [undefined]).map((owner) => ({ framework, owner })));
  const pages = await Promise.all(pairs.map(async ({ framework, owner }) => {
    const rows: Control[] = [];
    let first: ControlPage | undefined;
    for (let page = 1; page <= 20; page += 1) {
      const result = await readPage({ ...filters, framework, owner, page });
      first ??= result;
      rows.push(...result.controls);
      if (!result.hasMore) break;
    }
    return { first: first!, rows };
  }));
  const joined = new Map<string, Control>();
  for (const { rows } of pages) for (const row of rows) joined.set(row.id, row);
  const sorted = [...joined.values()].sort(compareControls(filters.sort));
  const page = filters.page ?? 1;
  const start = (page - 1) * REGISTER_PAGE_SIZE;
  const base = pages[0]!.first;
  return {
    ...base,
    controls: sorted.slice(start, start + REGISTER_PAGE_SIZE),
    hasMore: start + REGISTER_PAGE_SIZE < sorted.length,
    totalCount: sorted.length,
  };
}

/** The number of controls each facet value would show with the other filters as they are. */
export function useControlFacetCounts(
  access: WorkspaceAccess,
  filters: ControlListFilters,
  facet: "framework" | "owner",
  values: readonly string[],
  readPage: (filters: ControlListFilters, signal: AbortSignal) => Promise<ControlPage>,
): Map<string, number> {
  const { page: _page, sort: _sort, [facet]: _own, ...others } = filters;
  const results = useQueries({
    queries: values.map((value) => ({
      queryKey: ["controls-facet-count", ...sessionScopeKey(access), facet, value, others] as const,
      queryFn: ({ signal }: { signal: AbortSignal }) => readPage({ ...others, [facet]: value }, signal),
      staleTime: 30_000,
    })),
  });
  const counts = new Map<string, number>();
  results.forEach((result, index) => {
    if (result.data) counts.set(values[index]!, result.data.totalCount);
  });
  return counts;
}
