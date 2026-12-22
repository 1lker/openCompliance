import { Icon } from "@astryxdesign/core/Icon";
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

/** A list group's state as the same mark its rows' badges carry; the group's name says it in words. */
export function GroupMark({ tone }: { tone: GroupTone }) {
  return <span className="oc-group-mark" data-tone={tone} aria-hidden="true"><Icon icon={MARKS[tone]} size="sm" color="inherit" /></span>;
}
