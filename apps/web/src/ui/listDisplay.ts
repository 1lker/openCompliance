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
