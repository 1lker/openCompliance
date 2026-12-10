import { Text } from "@astryxdesign/core/Text";
import { formatDate } from "../ui/format";
import { InlineRow } from "../ui/layout";
import type { TrayItem } from "../ui/pickers/RecordPicker";
import { DueText } from "../ui/status/DueText";
import { PeriodAnswerText, RefusedMarker } from "./EngagementStates";
import {
  isValidIsoDate,
  periodKey,
  policyRosterRecord,
  policyRosterSelectionKey,
  policyVersionRecord,
  policyVersionSelectionKey,
} from "./helpers";
import type { SelectedPolicyRosterPin, SelectedPolicyVersionPin } from "./PolicyRosterPicker";
import type { RecordPeriod } from "./types";

export type PolicyWindowDates = {
  asOfDate?: string;
  periodFrom: string;
  periodUntil: string;
};

/** Returns the governing date that places a frozen policy version outside the engagement's dates, if any. */
export function versionOutsideWindowDate(
  item: Pick<SelectedPolicyVersionPin, "effectiveFrom" | "supersededOn">,
  { asOfDate, periodFrom, periodUntil }: PolicyWindowDates,
): { date: string; prefix: string } | null {
  if (asOfDate && isValidIsoDate(asOfDate)) {
    if (item.effectiveFrom > asOfDate) return { date: item.effectiveFrom, prefix: "In force from" };
    if (item.supersededOn !== null && item.supersededOn <= asOfDate) {
      return { date: item.supersededOn, prefix: "Superseded" };
    }
    return null;
  }
  if (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil) {
    if (item.effectiveFrom >= periodUntil) return { date: item.effectiveFrom, prefix: "In force from" };
    if (item.supersededOn !== null && item.supersededOn <= periodFrom) {
      return { date: item.supersededOn, prefix: "Superseded" };
    }
    return null;
  }
  return null;
}

/** Whether a dated acknowledgement roster falls outside the engagement's current UTC dates. */
export function isRosterOutsideWindow(
  item: Pick<SelectedPolicyRosterPin, "asOfOn">,
  { asOfDate, periodFrom, periodUntil }: PolicyWindowDates,
): boolean {
  if (asOfDate && isValidIsoDate(asOfDate)) {
    return item.asOfOn > asOfDate;
  }
  if (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil) {
    return item.asOfOn < periodFrom || item.asOfOn >= periodUntil;
  }
  return false;
}

/**
 * Builds `SelectionTray` items for frozen policy versions and dated acknowledgement rosters,
 * preserving both live pre-submit outside-window warnings and post-submit server refusals.
 */
export function buildPolicyRosterTrayItems({
  policyVersions,
  policyRosters,
  refusals,
  window,
  onRemoveVersion,
  onRemoveRoster,
}: {
  policyVersions: readonly SelectedPolicyVersionPin[];
  policyRosters: readonly SelectedPolicyRosterPin[];
  refusals?: ReadonlyMap<string, RecordPeriod>;
  window: PolicyWindowDates;
  onRemoveVersion: (item: SelectedPolicyVersionPin) => void;
  onRemoveRoster: (item: SelectedPolicyRosterPin) => void;
}): TrayItem[] {
  const versionItems: TrayItem[] = policyVersions.map((item) => {
    const refusal = refusals?.get(periodKey(policyVersionRecord(item)));
    const outsideWindow = !refusal ? versionOutsideWindowDate(item, window) : null;
    return {
      key: `policy_version:${policyVersionSelectionKey(item)}`,
      label: `${item.policyTitle} · v${item.revision}`,
      detail: <Text type="supporting" color="secondary">Frozen policy version</Text>,
      warning: refusal ? (
        <InlineRow>
          <PeriodAnswerText answer={refusal} failed={false} />
          <RefusedMarker />
        </InlineRow>
      ) : outsideWindow ? (
        <DueText
          date={outsideWindow.date}
          state="outside_period"
          prefix={outsideWindow.prefix}
        />
      ) : undefined,
      isRefused: refusal !== undefined,
      onRemove: () => onRemoveVersion(item),
    };
  });

  const rosterItems: TrayItem[] = policyRosters.map((item) => {
    const refusal = refusals?.get(periodKey(policyRosterRecord(item)));
    const outsideWindow = !refusal && isRosterOutsideWindow(item, window);
    return {
      key: `policy_roster:${policyRosterSelectionKey(item)}`,
      label: `${item.policyTitle} · v${item.revision} roster (${formatDate(item.asOfOn)})`,
      detail: <Text type="supporting" color="secondary">Acknowledgement roster</Text>,
      warning: refusal ? (
        <InlineRow>
          <PeriodAnswerText answer={refusal} failed={false} />
          <RefusedMarker />
        </InlineRow>
      ) : outsideWindow ? (
        <DueText
          date={item.asOfOn}
          state="outside_period"
          prefix="As of"
        />
      ) : undefined,
      isRefused: refusal !== undefined,
      onRemove: () => onRemoveRoster(item),
    };
  });

  return [...versionItems, ...rosterItems];
}
