export type ListDisplay = {
  grouped?: boolean;
  hidden?: string;
};

// Each register has one grouping dimension. Omit the register's defaults from links.
export function listDisplay(group: string, properties: string[], defaultGrouped = false) {
  return {
    read(params: URLSearchParams): ListDisplay {
      const value = params.get("group");
      const hidden = params.get("hide")?.split(",");
      return {
        grouped: value === group ? true : value === "none" ? false : defaultGrouped,
        hidden: properties.filter((key) => hidden?.includes(key)).join(",") || undefined,
      };
    },
    write(params: URLSearchParams, display: ListDisplay) {
      if (display.grouped !== undefined && display.grouped !== defaultGrouped) {
        params.set("group", display.grouped ? group : "none");
      }
      if (display.hidden) params.set("hide", display.hidden);
    },
  };
}

export function visibleProperties(display: ListDisplay, groupedProperty?: string) {
  const hidden = new Set(display.hidden?.split(","));
  if (groupedProperty) hidden.add(groupedProperty);
  return (key: string) => !hidden.has(key);
}

/**
 * Whether every row of a list (two or more) has the same value, such as one status: a status every row shares says
 * nothing about any row, so the rows leave it out (one row still shows it). The record and its peek keep it.
 */
export function isSharedByAll<T>(rows: readonly T[], pick: (row: T) => unknown): boolean {
  const [head, ...rest] = rows;
  if (head === undefined || rest.length === 0) return false;
  const first = pick(head);
  return rest.every((row) => pick(row) === first);
}
