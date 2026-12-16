import { formatCount } from "../format";

/** Unknown totals do not imply empty lists. A paged list may supply a lower bound like "25+". */
export function TabCount({ value }: { value?: number | string }) {
  if (value === undefined) return null;
  return <span className="oc-tab-count">{typeof value === "number" ? formatCount(value) : value}</span>;
}
