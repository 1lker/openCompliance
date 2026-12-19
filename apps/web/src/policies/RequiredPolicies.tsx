import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useRef, useState } from "react";
import { EmptyState, InlineFacts, PageFailure, RowSummary } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { GroupedRegister } from "../ui/layout/GroupedRegister";
import { RowHoverActions } from "../ui/layout/Rows";
import { isSharedByAll } from "../ui/listDisplay";
import { LifecycleText, lifecycleEntry } from "../ui/status/LifecycleText";
import {
  requirementGroups, type LinkedRequirement, type PolicyNeed, type PolicyStanding, type RequiredPolicy,
  type RequiredPolicyList, type RequiredPolicyNeed, type UnadoptedRequiredPolicy,
} from "./linksTransport";
import { policyRecordHref } from "./policyRoute";
import PolicyStatus, { PolicyNextReview, inForceText, stateRevision } from "./PolicyStatus";

/** A control created from a row's starter entry: once the list shows it, its row is the row that was opened. */
export type CreatedFromRow = { controlId: string; entryId: string };

export type RequiredPoliciesState =
  | { status: "loading" }
  | { status: "error" }
  | ({ status: "ready" } & RequiredPolicyList);

/** A row: a listed policy on its adopted starter control, or one whose starter control is not adopted. */
type ListedRow =
  | { id: string; kind: "adopted"; row: RequiredPolicy }
  | { id: string; kind: "not_adopted"; policy: UnadoptedRequiredPolicy };

/** Requirement codes by framework: `SOC 2: CC6.1 · ISO/IEC 27001: A.5.15, A.8.3`. */
export function RequirementCodes({ requirements }: { requirements: LinkedRequirement[] }) {
  const { t } = useTranslation("policies-risks-checks");
  if (requirements.length === 0) return <Text as="span" type="supporting" color="secondary">{t("policies.noActiveFramework")}</Text>;
  return (
    <Text as="span" type="supporting" color="secondary">
      {requirementGroups(requirements).map((group) => `${group.packName}: ${group.identifiers.join(", ")}`).join(" · ")}
    </Text>
  );
}

/** Why a framework lists the policy, as the framework pack states it. */
const needLabels: Record<PolicyNeed, string> = {
  get required() { return translate("policies.required"); },
  get required_when_applicable() { return translate("policies.requiredWhenTheControlIsApplicable"); },
  get expected_by_auditors() { return translate("policies.expectedByAuditors"); },
  get required_when_proportionate() { return translate("policies.requiredWhenProportionate"); },
};

/** How many policies the frameworks list and how many of them are missing, for the view's count. */
export function requiredCounts(state: RequiredPoliciesState): { listed: number; missing: number } | undefined {
  if (state.status !== "ready") return undefined;
  const missing = state.rows.filter((row) => row.status === "missing").length + state.notAdopted.length;
  return { listed: state.rows.length + state.notAdopted.length, missing };
}

/**
 * The requirement codes of one row. The framework's name leads its codes only when more than one framework lists
 * policies, so a single framework's long name is not repeated on every row.
 */
function codesText(requirements: LinkedRequirement[], namesFramework: boolean): string | false {
  if (requirements.length === 0) return false;
  return requirementGroups(requirements)
    .map((group) => (namesFramework ? `${group.packName} ${group.identifiers.join(", ")}` : group.identifiers.join(", ")))
    .join(", ");
}

/** Why the frameworks list the policy, each reason once. */
function needText(needs: RequiredPolicyNeed[]): string {
  return [...new Set(needs.map((item) => needLabels[item.need]))].join(", ");
}

function revisionState(policy: PolicyStanding) {
  return { ...policy, currentState: policy.state };
}

function rowStatus(item: ListedRow) {
  if (item.kind !== "adopted") return undefined;
  const { policies, status } = item.row;
  const source = policies[0]?.policy;
  if (status === "missing") {
    return source ? <PolicyStatus state={source.state} revision={stateRevision(revisionState(source))} /> : undefined;
  }
  return <LifecycleText kind="required_policy" state={status} detail={source && inForceText(revisionState(source))} />;
}

function rowTitleOf(item: ListedRow): string {
  return item.kind === "adopted" ? item.row.title : item.policy.title;
}

/**
 * A missing row's one main action, revealed on hover or focus: start from the template made for it when one
 * ships, otherwise link or create the policy, or add its control.
 */
function rowAction(item: ListedRow, templateId: string | undefined, { actionLabel, canAct, onAct, onAddStarter, onUseTemplate }: {
  actionLabel: string;
  canAct: boolean;
  onAct: (row: RequiredPolicy) => void;
  onAddStarter: (entryId: string, opener: HTMLButtonElement) => void;
  onUseTemplate: (templateId: string, opener?: HTMLButtonElement | null) => void;
}) {
  if (item.kind === "adopted" && item.row.status !== "missing") return undefined;
  const fromTemplate = item.kind === "adopted" && templateId !== undefined;
  const label = item.kind === "not_adopted"
    ? translate("policies.addControl")
    : fromTemplate ? translate("policies.startFromTemplate") : actionLabel;
  return (
    <RowHoverActions>
    <Button
      size="sm"
      label={label}
      aria-label={translate("policies.actionLabel", { action: label, title: rowTitleOf(item) })}
      variant="ghost"
      isDisabled={!canAct}
      onClick={(event) => {
        if (item.kind === "not_adopted") onAddStarter(item.policy.starterEntryId, event.currentTarget);
        else if (fromTemplate) onUseTemplate(templateId, event.currentTarget);
        else onAct(item.row);
      }}
    />
    </RowHoverActions>
  );
}

/**
 * The row's "⋯": the action the main button does not take. A row that starts from its template offers a blank or
 * linked policy here; a row whose control is not adopted yet offers its template.
 */
function RowMenu({ item, canAct, label, onSelect }: {
  item: ListedRow;
  canAct: boolean;
  label: string;
  onSelect: (opener: HTMLButtonElement | null) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const triggerRef = useRef<HTMLButtonElement>(null);
  return (
    <MoreMenu
      ref={triggerRef}
      label={t("policies.actionsFor", { title: rowTitleOf(item) })}
      alignment="end"
      isDisabled={!canAct}
      items={[{ label, onClick: () => onSelect(triggerRef.current) }]}
    />
  );
}

/**
 * The policies the active frameworks' packs list, as the Required view of the policy register: one row per policy, on
 * the adopted starter control that carries it. A row reads its requirement codes, then why the frameworks ask for it
 * or the policy linked to it, with whether a revision is in force at the end of the title line. A missing row shows
 * its one action; a linked row opens the linked policy. A listed policy whose starter control is not adopted is
 * missing, and its action adds that starter control.
 */
export default function RequiredPolicies({ state, actionLabel, canAct, createdFromRow, templateOf, onAct, onAddStarter, onUseTemplate, onRetry }: {
  state: RequiredPoliciesState;
  /** `Link policy` when the library has policies, `New policy` when it has none. */
  actionLabel: string;
  canAct: boolean;
  /**
   * The control a row's flow just created. Its row keeps the identity of the row the flow was opened from, so the row
   * stays on the page and the drawer's focus return lands on it.
   */
  createdFromRow?: CreatedFromRow;
  /**
   * The starter template a row starts from: the one whose primary starter control is the row's. A row offers it
   * while no policy is linked to it.
   */
  templateOf: (row: { controlId: string } | { starterEntryId: string }) => string | undefined;
  onAct: (row: RequiredPolicy) => void;
  /** Opens the starter controls flow on the entry; `opener` takes focus back when it closes. */
  onAddStarter: (entryId: string, opener: HTMLButtonElement) => void;
  /** Opens the template drawer on the template; `opener` takes focus back when it closes. */
  onUseTemplate: (templateId: string, opener?: HTMLButtonElement | null) => void;
  onRetry: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const listed: ListedRow[] = state.status === "ready" ? [
    ...state.rows.map((row): ListedRow => ({
      id: row.controlId === createdFromRow?.controlId ? `entry:${createdFromRow.entryId}` : `control:${row.controlId}`, kind: "adopted", row,
    })),
    ...state.notAdopted.map((policy): ListedRow => ({ id: `entry:${policy.starterEntryId}`, kind: "not_adopted", policy })),
  ] : [];
  const [open, setOpen] = useState<Record<string, boolean>>({ missing: true });
  const missing = listed.filter((item) => item.kind === "not_adopted" || item.row.status === "missing");
  const inForce = listed.filter((item) => item.kind === "adopted" && item.row.status !== "missing");
  const sections = [{ key: "missing", rows: missing }, { key: "in_force", rows: inForce }]
    .filter(({ rows }) => rows.length > 0)
    .map((section) => ({ ...section, open: open[section.key] ?? false }));
  const reviews = inForce.flatMap((item) => item.kind === "adopted" ? item.row.policies.slice(0, 1) : []);
  const hideNoDate = isSharedByAll(reviews, ({ policy }) => policy.nextReviewOn) && reviews[0]?.policy.nextReviewOn === null;
  const frameworks = new Set(listed.flatMap((item) => {
    const listedFor = item.kind === "adopted" ? item.row : item.policy;
    return [...listedFor.needs, ...listedFor.requirements].map((entry) => `${frameworkGroup(entry.framework, "").key}/${entry.edition}`);
  }));
  const namesFramework = frameworks.size > 1;
  // Why the frameworks list a policy is said on the row only when the rows differ; when every row has the same
  // reason ("Expected by auditors" on all of them) it tells the rows nothing apart.
  const needTexts = new Set(listed.map((item) => needText((item.kind === "adopted" ? item.row : item.policy).needs)));
  const namesNeed = needTexts.size > 1;

  const templateIdOf = (item: ListedRow) => (item.kind === "not_adopted"
    ? templateOf({ starterEntryId: item.policy.starterEntryId })
    : item.row.status === "missing" && item.row.policies.length === 0 ? templateOf({ controlId: item.row.controlId }) : undefined);

  const title = (item: ListedRow) => {
    const first = item.kind === "adopted" ? item.row.policies[0] : undefined;
    if (!first) return <Text as="span" dir="auto">{rowTitleOf(item)}</Text>;
    return <Link href={policyRecordHref(first.policy.policyId)}>{rowTitleOf(item)}</Link>;
  };

  const meta = (item: ListedRow) => {
    const listedFor = item.kind === "adopted" ? item.row : item.policy;
    const [first, ...others] = item.kind === "adopted" ? item.row.policies : [];
    const codes = codesText(listedFor.requirements, namesFramework);
    if (!first) {
      return (
        <InlineFacts items={[codes, namesNeed && needText(listedFor.needs)]} />
      );
    }
    return (
      <InlineFacts
        items={[
          codes,
          (others.length > 0 || first.policy.title.toLowerCase() !== rowTitleOf(item).toLowerCase()) && <bdi key="policy">{others.length > 0 ? t("policies.linkedPolicies", { title: first.policy.title, count: others.length, value: formatInlineCount(others.length) }) : first.policy.title}</bdi>,
          first.policy.inForceRevision !== null && !hideNoDate && (
            <PolicyNextReview key="review" policy={first.policy} prefix={t("policies.nextReview")} size="supporting" />
          ),
        ]}
      />
    );
  };

  /** The ⋯ menu of a missing row: the other way to start it. */
  const menuOf = (item: ListedRow, templateId: string | undefined) => {
    if (templateId === undefined) return undefined;
    if (item.kind === "not_adopted") {
      return <RowMenu item={item} canAct={canAct} label={t("policies.useTemplate")} onSelect={(opener) => onUseTemplate(templateId, opener)} />;
    }
    const { row } = item;
    return <RowMenu item={item} canAct={canAct} label={actionLabel} onSelect={() => onAct(row)} />;
  };

  const hasMenus = listed.some((item) => templateIdOf(item) !== undefined);

  const columns: TableColumn<ListedRow>[] = [{
    key: "policy",
    header: t("policies.requiredPolicy"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (item) => {
      const templateId = templateIdOf(item);
      return (
        <RowSummary
          title={title(item)}
          status={rowStatus(item)}
          statusSize="standard"
          keepsActionSlot
          meta={meta(item)}
          action={rowAction(item, templateId, { actionLabel, canAct, onAct, onAddStarter, onUseTemplate })}
          menu={menuOf(item, templateId)}
          keepsMenuSlot={hasMenus}
        />
      );
    },
  }];

  if (state.status === "loading") return <RegionSkeleton label={t("policies.loadingRequiredPolicies")} rows={2} />;
  if (state.status === "error") {
    return <PageFailure kind="load" headingLevel={2} title={t("policies.requiredLoadFailed")} onRetry={onRetry} />;
  }
  if (listed.length === 0) {
    return (
      <EmptyState
        headingLevel={2}
        variant="first-use"
        placement="region"
        hint={t("policies.requiredPoliciesHint")}
      >
        {t("policies.noRequiredPoliciesYet")}
      </EmptyState>
    );
  }
  return (
    <GroupedRegister
      groups={{
        sections,
        visible: sections.flatMap((section) => section.open ? section.rows : []),
        toggle: (key, value) => setOpen((previous) => ({ ...previous, [key]: value })),
      }}
      groupLabel={(item) => lifecycleEntry("required_policy",
        item.kind === "not_adopted" || item.row.status === "missing" ? "missing" : "in_force").label}
      kind="records"
      aria-label={t("policies.requiredByTheActiveFrameworks")}
      data={listed}
      idKey="id"
      emptyState={false}
      columns={columns}
      isOneColumnList
    />
  );
}
