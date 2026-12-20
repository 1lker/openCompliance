import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { DebouncedSearch } from "../forms/useDebouncedSearch";
import { formatCount } from "../format";
import "./page.css";

export type AssignmentFilter = "all" | "overdue" | "manual";
export function AssignmentTools({ byPerson, filter, search, counts, onGroup, onFilter }: {
  byPerson: boolean;
  filter: AssignmentFilter;
  search: DebouncedSearch;
  counts?: { totalCount: number; overdueCount: number; manualCount: number };
  onGroup: (byPerson: boolean) => void;
  onFilter: (filter: AssignmentFilter) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const choices = [
    ["all", t("policies.all"), counts?.totalCount],
    ["overdue", t("ack.overdue"), counts?.overdueCount],
    ["manual", t("ack.manual"), counts?.manualCount],
  ] as const;
  return (
    <div className="oc-assignment-tools">
      <SegmentedControl label={t("ack.groupBy")} value={byPerson ? "person" : "policy"} onChange={(id) => onGroup(id === "person")}>
        <SegmentedControlItem value="policy" label={t("ack.byPolicy")} />
        <SegmentedControlItem value="person" label={t("ack.byPerson")} />
      </SegmentedControl>
      <div className="oc-assignment-filters" role="group" aria-label={t("ack.outstanding")}>
        {choices.map(([key, label, count]) => (
          <button key={key} type="button" aria-pressed={filter === key} onClick={() => onFilter(key)}>
            {label}{count !== undefined && <span>{formatCount(count)}</span>}
          </button>
        ))}
      </div>
      <div className="oc-assignment-search">
        <TextInput type="search" label={t("ack.searchPending")} isLabelHidden startIcon="search"
          placeholder={t("ack.searchPending")} value={search.draft} onChange={search.onChange} onKeyDown={search.onKeyDown} />
      </div>
    </div>
  );
}

export function AssignmentColumns({ byPerson }: { byPerson: boolean }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <div className="oc-assignment-columns" aria-hidden="true">
      <span>{t(byPerson ? "ack.policyName" : "ack.person")}</span>
      <span>{t("ack.delivery")}</span>
      <span>{t("ack.assigned")}</span>
      <span>{t("ack.due")}</span>
      <span>{t("ack.status")}</span>
      <span>{t("ack.actions")}</span>
    </div>
  );
}

export function AssignmentActions({ copy, remind, preview, more }: { more?: ReactNode; copy?: ReactNode; remind?: ReactNode; preview: ReactNode }) {
  return <div className="oc-assignment-actions" data-roster={more ? "true" : undefined}><span>{copy}</span><span>{remind}</span><span>{preview}</span>{more && <span>{more}</span>}</div>;
}
