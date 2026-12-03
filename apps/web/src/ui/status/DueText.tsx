import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../DateText";
import { formatLateness } from "../format";
import "../icons";
import "../ui.css";

/** The server computes the state against its clock; the web only renders it. */
export type TimeState = "none" | "due_soon" | "waiting" | "overdue" | "expired" | "stale" | "period_ended";

export const DEFAULT_NO_DATE_TEXT = "No due date";

type TimeForm = {
  icon: IconName | `oc:${string}`;
  tone: "secondary" | "warning";
  text: (date: ReactNode) => ReactNode;
};

/** Attention states are warning amber, the rest stay neutral; the text always carries the date. */
const TIME_FORMS: Record<Exclude<TimeState, "none">, TimeForm> = {
  due_soon: { icon: "clock", tone: "secondary", text: (date) => <>Due {date}</> },
  waiting: { icon: "clock", tone: "secondary", text: (date) => <>Waiting since {date}</> },
  overdue: { icon: "warning", tone: "warning", text: (date) => <>Overdue · due {date}</> },
  expired: { icon: "warning", tone: "warning", text: (date) => <>Expired {date}</> },
  stale: { icon: "warning", tone: "warning", text: (date) => <>Stale · collected {date}</> },
  period_ended: { icon: "oc:periodEnded", tone: "secondary", text: (date) => <>Period ended {date}</> },
};

/**
 * A governing date with its time state: "Overdue · due 28 Nov 2026". With no
 * state the date stands alone, optionally led by a word ("Expires 14 Jan 2027").
 * `asOf` is the server's clock; with it an overdue item also says how far behind.
 */
export function DueText({
  date,
  state,
  prefix,
  asOf,
  noDateText = DEFAULT_NO_DATE_TEXT,
}: {
  date: string | null;
  state: TimeState;
  prefix?: string;
  asOf?: string;
  noDateText?: string;
}) {
  if (!date) return <Text type="body" color="secondary">{noDateText}</Text>;
  if (state === "none") {
    return (
      <Text type="body">
        {prefix ? `${prefix} ` : ""}
        <DateText value={date} />
      </Text>
    );
  }
  const form = TIME_FORMS[state];
  const lateness = state === "overdue" && asOf ? formatLateness(date, asOf) : null;
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon={form.icon} size="sm" color={form.tone} />
      <Text type="body">
        {form.text(<DateText value={date} />)}
        {lateness ? ` · ${lateness}` : ""}
      </Text>
    </HStack>
  );
}
