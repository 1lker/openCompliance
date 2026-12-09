import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Facts, FilterBar } from "../ui/layout";
import {
  allWorkKinds,
  workGroupKeys,
  type WorkGroupKey,
  type WorkGroups,
  type WorkKind,
  type WorkScope,
} from "./transport";

/** Distinct option labels for the Kind filter dropdown (differentiating failed vs insufficient checks). */
export const kindFilterLabels: Record<WorkKind, string> = {
  control_review: "Control review",
  evidence_request: "Evidence request",
  remediation_task: "Remediation",
  exception_decision: "Exception decision",
  expired_exception: "Expired exception",
  policy_acknowledgement: "Policy acknowledgement",
  finding: "External finding",
  engagement: "Audit engagement",
  vendor_review: "Vendor review",
  vendor_certificate: "Vendor certificate",
  failed_check: "Failed check",
  insufficient_evidence: "Insufficient evidence",
  policy_approval: "Policy approval",
  control_owner: "Control",
  risk_owner: "Risk",
  connector_attention: "Connection",
  risk_acceptance_decision: "Risk acceptance",
  risk_acceptance_review: "Risk acceptance review",
  management_review: "Management review",
  internal_audit: "Internal audit",
  corrective_action: "Corrective action",
  review_follow_up: "Auditor follow-up",
  setup_evidence: "Required evidence",
  setup_policy: "Required policy",
  setup_step: "Setup step",
};

/** Kinds with an owner/assignee slot that can appear in the "no owner" scope. */
const NO_OWNER_KINDS: readonly WorkKind[] = [
  "control_owner",
  "risk_owner",
  "evidence_request",
  "remediation_task",
  "corrective_action",
  "expired_exception",
  "risk_acceptance_review",
  "vendor_review",
  "vendor_certificate",
  "setup_evidence",
  "setup_policy",
];

/** Heading for each urgency group, adjusting "Waiting for you" in team scopes. */
export function groupTitle(key: WorkGroupKey, scope: WorkScope): string {
  switch (key) {
    case "overdue":
      return "Overdue";
    case "waiting":
      return scope === "mine" ? "Waiting for you" : "Waiting";
    case "dueSoon":
      return "Due soon";
    case "upcoming":
      return "Upcoming";
    case "noDate":
      return "No due date";
  }
}

/** Ordered list of kinds to offer in the Kind filter for the current scope. */
export function availableKindOptions(
  scope: WorkScope,
  asked: readonly WorkKind[],
  presentKinds: readonly WorkKind[],
  selectedKinds: readonly WorkKind[],
): { value: WorkKind; label: string }[] {
  const ordered: WorkKind[] = [];
  const seen = new Set<WorkKind>();
  const add = (kind: WorkKind) => {
    if (seen.has(kind)) return;
    seen.add(kind);
    ordered.push(kind);
  };
  if (asked.length > 0) {
    for (const kind of asked) add(kind);
  } else if (scope === "no_owner") {
    for (const kind of NO_OWNER_KINDS) add(kind);
  } else if (scope === "everyone") {
    for (const kind of allWorkKinds) {
      if (kind !== "engagement") add(kind);
    }
  }
  for (const kind of presentKinds) add(kind);
  for (const kind of selectedKinds) add(kind);
  return ordered.map((kind) => ({ value: kind, label: kindFilterLabels[kind] }));
}

export function MyWorkFilterBar({
  canManageTeam,
  scope,
  onScopeChange,
  kindOptions,
  selectedKinds,
  onKindsChange,
  dueSoonDays,
  groups,
  selectedUrgencies,
  onUrgenciesChange,
  onClearFilters,
  visibleTotal,
  asOf,
  hasFilters,
}: {
  canManageTeam: boolean;
  scope: WorkScope;
  onScopeChange: (next: WorkScope) => void;
  kindOptions: readonly { value: WorkKind; label: string }[];
  selectedKinds: readonly WorkKind[];
  onKindsChange: (next: WorkKind[]) => void;
  dueSoonDays: number | null;
  groups: WorkGroups;
  selectedUrgencies: readonly WorkGroupKey[];
  onUrgenciesChange: (next: WorkGroupKey[]) => void;
  onClearFilters: () => void;
  visibleTotal: number;
  asOf: string;
  hasFilters: boolean;
}) {
  const nonEmptyCount = workGroupKeys.filter((key) => groups[key].total > 0).length;
  const urgencyOptions = workGroupKeys
    .filter((key) => key !== "dueSoon" || dueSoonDays !== null || groups.dueSoon.total > 0 || selectedUrgencies.includes("dueSoon"))
    .map((key) => ({ value: key, label: groupTitle(key, scope) }));
  const showKindFilter = kindOptions.length > 1 || selectedKinds.length > 0;
  const showUrgencyFilter = canManageTeam || nonEmptyCount > 1 || selectedUrgencies.length > 0;
  const showCount = visibleTotal > 0 || scope !== "mine" || hasFilters;
  const countNode = showCount ? (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {visibleTotal} {visibleTotal === 1 ? "item" : "items"} · As of <DateText value={asOf} withTime />
    </Text>
  ) : undefined;

  return (
    <FilterBar label="Filter work queue" count={countNode}>
      {canManageTeam && (
        <SegmentedControl
          label="Queue scope"
          value={scope}
          onChange={(value) => {
            if (value === "mine" || value === "everyone" || value === "no_owner") {
              onScopeChange(value);
            }
          }}
        >
          <SegmentedControlItem value="mine" label="Mine" />
          <SegmentedControlItem value="everyone" label="Everyone" />
          <SegmentedControlItem value="no_owner" label="No owner" />
        </SegmentedControl>
      )}
      {showKindFilter && (
        <MultiSelector
          label="Kind"
          isLabelHidden
          placeholder="All kinds"
          hasClear
          value={[...selectedKinds]}
          options={[...kindOptions]}
          onChange={(values) => onKindsChange(values as WorkKind[])}
        />
      )}
      {showUrgencyFilter && (
        <MultiSelector
          label="Urgency"
          isLabelHidden
          placeholder="All urgency groups"
          hasClear
          value={[...selectedUrgencies]}
          options={urgencyOptions}
          onChange={(values) => onUrgenciesChange(values as WorkGroupKey[])}
        />
      )}
      {hasFilters && <Button label="Clear filters" variant="ghost" onClick={onClearFilters} />}
    </FilterBar>
  );
}

/** Frameless summary strip of non-empty urgency group counts when two or more groups have open work. */
export function UrgencySummary({
  groups,
  scope,
}: {
  groups: WorkGroups;
  scope: WorkScope;
}) {
  const nonEmpty = workGroupKeys.filter((key) => groups[key].total > 0);
  if (nonEmpty.length < 2) return null;
  return (
    <Facts placement="page" aria-label="Items by urgency">
      {nonEmpty.map((key) => (
        <MetadataListItem key={key} label={groupTitle(key, scope)}>
          <Text hasTabularNumbers>{groups[key].total}</Text>
        </MetadataListItem>
      ))}
    </Facts>
  );
}
