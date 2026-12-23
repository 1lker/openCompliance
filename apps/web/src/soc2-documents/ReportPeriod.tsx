import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import type { Soc2Summary } from "./transport";

/** The time the document speaks about, as far as it is known: a letter's own days, a period, or one date. */
export function reportPeriod({ reportType, details }: Pick<Soc2Summary, "reportType" | "details">): ReactNode {
  const { asOf, periodFrom, periodThrough } = details;
  if (reportType === "type1") return asOf && <DateText value={asOf} />;
  return periodFrom && periodThrough && <><DateText value={periodFrom} /> – <DateText value={periodThrough} /></>;
}
