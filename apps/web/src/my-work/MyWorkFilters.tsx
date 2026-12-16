import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { i18n } from "../i18n";
import type { DebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { WorkSegments, WorkToolbar } from "../ui/MyWorkLayout";
import { useIsNarrow } from "../ui/breakpoints";
import { formatDateTime } from "../ui/format";
import { FilterBar, ViewTabs, NarrowFilters } from "../ui/layout";
import {
  allWorkKinds,
  groupRecords,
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
  get vendor_agreement_renewal() { return i18n.t("myWork.vendorAgreementRenewal"); },
  failed_check: "Failed check",
  insufficient_evidence: "Insufficient evidence",
  policy_approval: "Policy approval",
  control_owner: "Control",
  risk_owner: "Risk",
  connector_attention: "Connection",
  risk_acceptance_decision: "Risk acceptance",
  risk_acceptance_review: "Risk acceptance review",
  risk_owner_acceptance: "Residual risk acceptance",
  management_review: "Management review",
  internal_audit: "Internal audit",
  corrective_action: "Corrective action",
  review_follow_up: "Auditor follow-up",
  setup_evidence: "Required evidence",
  setup_policy: "Required policy",
  setup_step: "Setup step",
  processing_activity: "Processing activity",
  data_subject_request: "Data subject request",
  vulnerability: "Vulnerability",
  change_record: "Change record",
  security_incident: "Security incident",
  incident_follow_up: "Incident follow-up",
  policy_acknowledgements_overdue: "Overdue acknowledgements",
  policy_acknowledgement_renewal: "Acknowledgement renewal",
  training: "Training",
  mention: "Mention",
  ad_hoc_task: "Task",
};

/** Kinds with an owner/assignee slot that can appear in the "no owner" scope. */
const NO_OWNER_KINDS: readonly WorkKind[] = [
  "control_review",
  "control_owner",
  "risk_owner",
  "evidence_request",
  "remediation_task",
  "corrective_action",
  "expired_exception",
  "risk_acceptance_review",
  "vendor_review",
  "vendor_certificate",
  "vendor_agreement_renewal",
  "setup_evidence",
  "setup_policy",
  "processing_activity",
  "data_subject_request",
  "vulnerability",
  "change_record",
  "security_incident",
  "incident_follow_up",
  "ad_hoc_task",
];

/** Heading for each urgency group, adjusting "Waiting for you" in team scopes. */
export function groupTitle(key: WorkGroupKey, scope: WorkScope): string {
  switch (key) {
    case "overdue":
      return "Overdue";
    case "waiting":
      return scope === "mine" ? "Waiting for you" : "Waiting";
    case "dueToday":
      return "Due today";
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

/** The queue's views for a member who manages the team's work, in tab order. */
const SCOPE_TABS: readonly { id: WorkScope; label: string }[] = [
  { id: "mine", label: "Mine" },
  { id: "everyone", label: "Everyone" },
  { id: "no_owner", label: "No owner" },
];

export function MyWorkFilterBar({
  search,
  canManageTeam,
  scope,
  scopeHref,
  onScopeChange,
  kindOptions,
  selectedKinds,
  onKindsChange,
  groups,
  selectedUrgencies,
  onUrgenciesChange,
  onClearFilters,
  total,
  dueSoonDays,
  asOf,
  isLoaded,
  hasFilters,
}: {
  search: DebouncedSearch;
  canManageTeam: boolean;
  scope: WorkScope;
  /** The address of the queue in another scope, with the filters kept. */
  scopeHref: (scope: WorkScope) => string;
  /** Switches the scope in place on a plain click on a tab, keeping the page and the focused tab mounted. */
  onScopeChange: (scope: WorkScope) => void;
  kindOptions: readonly { value: WorkKind; label: string }[];
  selectedKinds: readonly WorkKind[];
  onKindsChange: (next: WorkKind[]) => void;
  groups?: WorkGroups;
  selectedUrgencies: readonly WorkGroupKey[];
  onUrgenciesChange: (next: WorkGroupKey[]) => void;
  onClearFilters: () => void;
  total: number;
  dueSoonDays?: number | null;
  asOf?: string;
  isLoaded: boolean;
  hasFilters: boolean;
}) {
  const narrow = useIsNarrow();
  const urgencyOptions = workGroupKeys
    .filter((key) => (groups ? groups[key].total > 0 : false) || selectedUrgencies.includes(key))
    .map((key) => ({ value: key, label: groupTitle(key, scope) }));
  const showKindFilter = selectedKinds.length > 0 || ((!isLoaded || total > 0) && kindOptions.length > 1);
  // Every filter in the URL keeps a visible control that names it: Home's "Due today" opens this queue filtered by
  // urgency, so the Urgency selector stays beside the urgency toggles.
  const showUrgencyFilter =
    urgencyOptions.length > 1
    || selectedUrgencies.length > 0
    || (canManageTeam && urgencyOptions.length > 0);
  const showCount = total > 0 || scope !== "mine" || hasFilters;
  const weekDetail = dueSoonDays == null
    ? "Due today only"
    : `Due today or within ${dueSoonDays} ${dueSoonDays === 1 ? "day" : "days"}`;
  const chips: { label: string; keys: WorkGroupKey[]; detail?: string }[] = [
    { label: "Overdue", keys: ["overdue"] },
    { label: "This week", keys: ["dueToday", "dueSoon"], detail: weekDetail },
    { label: "Waiting", keys: ["waiting"] },
    { label: "Later", keys: ["upcoming", "noDate"], detail: "Upcoming or no due date" },
  ];
  const countNode = groups && asOf && showCount ? chips.map(({ label, keys, detail }) => {
    const count = keys.reduce((sum, key) => sum + groupRecords(groups[key]), 0);
    const active = selectedUrgencies.length === keys.length && keys.every((key) => selectedUrgencies.includes(key));
    return {
      label, count, active,
      tooltip: `${detail ? detail + ". " : ""}As of ${formatDateTime(asOf)}`,
      toggle: () => onUrgenciesChange(active ? [] : keys),
    };
  }) : undefined;

  const hasSecondaryControls = showKindFilter || showUrgencyFilter;
  const secondaryCount = (selectedKinds.length > 0 ? 1 : 0) + (selectedUrgencies.length > 0 ? 1 : 0);
  const secondaryControls = hasSecondaryControls ? (
    <>
      {showKindFilter && (
        <MultiSelector
          label="Kind"
          isLabelHidden
          placeholder="Kind"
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
          placeholder="Urgency"
          hasClear
          value={[...selectedUrgencies]}
          options={urgencyOptions}
          onChange={(values) => onUrgenciesChange(values as WorkGroupKey[])}
        />
      )}
    </>
  ) : null;

  return (
    <WorkToolbar>
      {canManageTeam && (
        <ViewTabs
          label="Queue scope"
          tabs={SCOPE_TABS.map((tab) => ({ ...tab, href: scopeHref(tab.id) }))}
          currentId={scope}
          onSelect={(id) => onScopeChange(id as WorkScope)}
          end={countNode && <WorkSegments items={countNode} />}
        />
      )}
      {!canManageTeam && countNode && <WorkSegments items={countNode} />}
      <FilterBar label="Filter work queue">
        <TextInput
          label="Search work"
          isLabelHidden
          placeholder="Search work"
          type="search"
          startIcon="search"
          hasClear
          value={search.draft}
          onChange={search.onChange}
          onKeyDown={search.onKeyDown}
        />
        {hasSecondaryControls && (narrow ? (
          <NarrowFilters activeCount={secondaryCount}>{secondaryControls}</NarrowFilters>
        ) : secondaryControls)}
        {hasFilters && !narrow && (
          <Button label="Clear filters" variant="ghost" icon={<Icon icon="close" />} onClick={onClearFilters} />
        )}
      </FilterBar>
    </WorkToolbar>
  );
}
