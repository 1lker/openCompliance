import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../DateText";
import "../icons";
import "../ui.css";
import { DueText } from "./DueText";

/** How recent a control's evidence is; the server computes it against its clock. */
export type FreshnessState = "current" | "due_soon" | "stale" | "never_provided";

export const FRESHNESS_LABELS: Record<FreshnessState, string> = {
  current: "Current",
  due_soon: "Due soon",
  stale: "Stale",
  never_provided: "Never provided",
};

/**
 * Evidence freshness as icon and text: `Current · collected 3 Dec 2026`,
 * `Due 15 Jan 2027`, `Stale · collected 30 Jun 2026`, `Never provided`.
 */
export function FreshnessText({ state, date }: { state: FreshnessState; date: string | null }) {
  if (state === "due_soon" || state === "stale") return <DueText date={date} state={state} />;
  if (state === "current") {
    return (
      <HStack gap={1.5} vAlign="center" className="oc-status-text">
        <Icon icon="oc:evidenceCurrent" size="sm" color="secondary" />
        <Text type="body">
          Current{date ? <> · collected <DateText value={date} /></> : null}
        </Text>
      </HStack>
    );
  }
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon="oc:evidenceNeverProvided" size="sm" color="secondary" />
      <Text type="body">{FRESHNESS_LABELS.never_provided}</Text>
    </HStack>
  );
}
