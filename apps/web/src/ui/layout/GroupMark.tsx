import { Icon } from "@astryxdesign/core/Icon";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import type { ReactNode } from "react";
import type { OcIconName } from "../icons";
import "../icons";
import "./row-facts.css";

export type GroupTone = "danger" | "attention" | "gap" | "good" | "neutral" | "idle";

const MARKS: Record<GroupTone, OcIconName> = {
  danger: "oc:glyphFailure",
  attention: "oc:glyphAttention",
  gap: "oc:glyphGap",
  good: "oc:glyphDone",
  neutral: "oc:glyphProgress",
  idle: "oc:glyphIdle",
};

/** One row's state as a mark before its title, named for assistive technology and in a tip: the row's own words give the reason. */
export function RowStateMark({ tone, label }: { tone: GroupTone; label: string }) {
  return (
    <Tooltip content={label}>
      <span className="oc-group-mark" data-tone={tone} role="img" aria-label={label}><Icon icon={MARKS[tone]} size="sm" color="inherit" /></span>
    </Tooltip>
  );
}

/** A row's title behind its state mark; the facts under it on a phone line up with the title's words. */
export function MarkedTitle({ mark, children }: { mark: ReactNode; children: ReactNode }) {
  return <span className="oc-marked-title">{mark}<span>{children}</span></span>;
}

/** A list group's state as the same mark its rows' badges carry; the group's name says it in words. */
export function GroupMark({ tone }: { tone: GroupTone }) {
  return <span className="oc-group-mark" data-tone={tone} aria-hidden="true"><Icon icon={MARKS[tone]} size="sm" color="inherit" /></span>;
}
