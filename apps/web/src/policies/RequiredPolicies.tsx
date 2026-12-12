import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useRef, type ReactNode } from "react";
import { InlineFacts, InlineRow, PageFailure, Region, RegisterTable, RowHoverActions, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import {
  requirementGroups, type LinkedRequirement, type PolicyNeed, type RequiredPolicy, type RequiredPolicyList,
  type RequiredPolicyNeed, type UnadoptedRequiredPolicy,
} from "./linksTransport";

/** A control created from a row's starter entry: once the list shows it, its row is the row that was opened. */
export type CreatedFromRow = { controlId: string; entryId: string };

export type RequiredPoliciesState =
  | { status: "loading" }
  | { status: "error" }
  | ({ status: "ready" } & RequiredPolicyList);

/** A table row: a listed policy on its adopted starter control, or one whose starter control is not adopted. */
type ListedRow =
  | { id: string; kind: "adopted"; row: RequiredPolicy }
  | { id: string; kind: "not_adopted"; policy: UnadoptedRequiredPolicy };

/** Requirement codes by framework: `SOC 2: CC6.1 · ISO/IEC 27001: A.5.15, A.8.3`. */
export function RequirementCodes({ requirements }: { requirements: LinkedRequirement[] }) {
  if (requirements.length === 0) return <Text as="span" type="supporting" color="secondary">No active framework</Text>;
  return (
    <Text as="span" type="supporting" color="secondary">
      {requirementGroups(requirements).map((group) => `${group.packName}: ${group.identifiers.join(", ")}`).join(" · ")}
    </Text>
  );
}

/** Why a framework lists the policy, as the framework pack states it. */
const needLabels: Record<PolicyNeed, string> = {
  required: "Required",
  required_when_applicable: "Required when the control is applicable",
  expected_by_auditors: "Expected by auditors",
  required_when_proportionate: "Required when proportionate",
};

function acknowledgementText({ acknowledged, assigned }: { acknowledged: number; assigned: number }): string {
  return assigned === 0 ? "No acknowledgements assigned" : `${acknowledged} of ${assigned} acknowledged`;
}

function moreLinkedText(count: number): string {
  return `and ${count} more linked ${count === 1 ? "policy" : "policies"}`;
}

type FrameworkLine = {
  key: string;
  framework: string;
  packName: string;
  need?: PolicyNeed;
  identifiers: string[];
};

/** One entry per active framework that asks for the policy, combining why it asks and its requirement codes. */
function frameworkLines(needs: RequiredPolicyNeed[], requirements: LinkedRequirement[]): FrameworkLine[] {
  const groups = new Map<string, FrameworkLine>();
  for (const item of needs) {
    const key = `${item.framework}/${item.edition}`;
    groups.set(key, { key, framework: item.framework, packName: item.packName, need: item.need, identifiers: [] });
  }
  for (const requirement of requirements) {
    const key = `${requirement.framework}/${requirement.edition}`;
    const group = groups.get(key) ?? {
      key, framework: requirement.framework, packName: requirement.packName, identifiers: [],
    };
    group.identifiers.push(requirement.identifier);
    groups.set(key, group);
  }
  return [...groups.values()];
}

/** One line per active framework that lists the policy, with its mark. */
function FrameworkLines({ needs, requirements }: { needs: RequiredPolicyNeed[]; requirements: LinkedRequirement[] }) {
  return frameworkLines(needs, requirements).map((line) => (
    <Mark key={line.key} kind="framework" id={line.framework}>
      <InlineFacts
        items={[
          <Text key="pack" as="span" type="supporting" color="primary">{line.packName}</Text>,
          line.need ? needLabels[line.need] : false,
          line.identifiers.length > 0 ? line.identifiers.join(", ") : false,
        ]}
      />
    </Mark>
  ));
}

/** The policy name and one line per active framework requirement, with its mark. */
function RequiredFor({ title, needs, requirements }: {
  title: string;
  needs: RequiredPolicyNeed[];
  requirements: LinkedRequirement[];
}) {
  return (
    <TightStack>
      <Text as="span" weight="semibold" dir="auto">{title}</Text>
      <FrameworkLines needs={needs} requirements={requirements} />
    </TightStack>
  );
}

function RowStatus({ row }: { row: RequiredPolicy | undefined }) {
  if (!row) return <LifecycleText kind="required_policy" state="missing" />;
  const source = row.policies[0]?.policy;
  const revision = row.status !== "missing" && source?.inForceRevision ? `Revision ${source.inForceRevision}` : undefined;
  return <LifecycleText kind="required_policy" state={row.status} detail={revision} />;
}

function LinkedPolicy({ row }: { row: RequiredPolicy | undefined }) {
  const [first, ...others] = row?.policies ?? [];
  if (!first) return <Text as="span" color="secondary">No policy linked</Text>;
  const { acknowledgements, policy } = first;
  return (
    <TightStack>
      <Text as="span" weight="semibold" dir="auto">{policy.title}</Text>
      {policy.state !== "in_force" && <PolicyStatus state={policy.state} revision={policy.currentRevision} />}
      {acknowledgements && (
        <Text as="span" type="supporting" color="secondary">{acknowledgementText(acknowledgements)}</Text>
      )}
      {others.length > 0 && (
        <Text as="span" type="supporting" color="secondary">{moreLinkedText(others.length)}</Text>
      )}
    </TightStack>
  );
}

/**
 * A stacked row in three layers: the policy with its state, the frameworks that list it, and the linked policy's
 * facts. The row's actions follow.
 */
function StackedRequiredPolicy({ title, needs, requirements, row, actions }: {
  title: string;
  needs: RequiredPolicyNeed[];
  requirements: LinkedRequirement[];
  row: RequiredPolicy | undefined;
  actions: ReactNode;
}) {
  const [first, ...others] = row?.policies ?? [];
  const policy = first?.policy;
  return (
    <TightStack>
      <InlineRow justify="between" vAlign="start" wrap="nowrap">
        <InlineRow>
          <Text as="span" weight="semibold" dir="auto">{title}</Text>
          <RowStatus row={row} />
        </InlineRow>
        {actions}
      </InlineRow>
      <FrameworkLines needs={needs} requirements={requirements} />
      <InlineFacts
        items={[
          policy ? <bdi key="policy">{policy.title}</bdi> : "No policy linked",
          policy && policy.state !== "in_force"
            && <PolicyStatus key="state" state={policy.state} revision={policy.currentRevision} size="supporting" />,
          first?.acknowledgements && acknowledgementText(first.acknowledgements),
          others.length > 0 && moreLinkedText(others.length),
          policy?.inForceRevision != null && <NextReview key="review" row={row} prefix="Next review" size="supporting" />,
        ]}
      />
    </TightStack>
  );
}

/** Single row overflow menu folding the row's policy action and optional template action (R5). */
function RequiredPolicyMenu({
  item,
  actionLabel,
  canAct,
  templateId,
  onAct,
  onAddStarter,
  onUseTemplate,
}: {
  item: ListedRow;
  actionLabel: "Link policy" | "New policy";
  canAct: boolean;
  templateId: string | undefined;
  onAct: (row: RequiredPolicy) => void;
  onAddStarter: (entryId: string, opener: HTMLButtonElement) => void;
  onUseTemplate: (templateId: string, opener?: HTMLButtonElement | null) => void;
}) {
  const triggerRef = useRef<HTMLButtonElement>(null);
  const rowTitle = item.kind === "adopted" ? item.row.title : item.policy.title;
  const items: MoreMenuProps["items"] = [];
  if (item.kind === "not_adopted") {
    items.push({
      label: "Add control",
      onClick: () => {
        const opener = triggerRef.current;
        if (opener) onAddStarter(item.policy.starterEntryId, opener);
      },
    });
  } else if (item.row.status === "missing") {
    items.push({
      label: actionLabel,
      onClick: () => onAct(item.row),
    });
  }
  if (items.length === 0) return null;
  if (templateId !== undefined) {
    items.push({
      label: "Use template",
      onClick: () => onUseTemplate(templateId, triggerRef.current),
    });
  }
  return (
    <RowHoverActions>
      <MoreMenu
        ref={triggerRef}
        label={`More actions for ${rowTitle}`}
        alignment="end"
        isDisabled={!canAct}
        items={items}
      />
    </RowHoverActions>
  );
}

function NextReview({ row, prefix, size }: { row: RequiredPolicy | undefined; prefix?: string; size?: StatusTextSize }) {
  const source = row?.policies[0]?.policy;
  if (!source) return <DueText date={null} state="none" noDateText="No review date" size={size} />;
  return <PolicyNextReview policy={source} prefix={prefix} size={size} />;
}

/**
 * The policies the active frameworks' packs list: one row per policy, on the adopted starter control that carries it,
 * with why each framework lists it, the policy linked to it and whether a revision of that policy is in force. A
 * listed policy whose starter control is not adopted is missing, and its action adds that starter control.
 */
export default function RequiredPolicies({ state, actionLabel, hasPolicies, canAct, createdFromRow, templateOf, onAct, onAddStarter, onUseTemplate, onRetry }: {
  state: RequiredPoliciesState;
  /** `Link policy` when the library has policies, `New policy` when it has none. */
  actionLabel: "Link policy" | "New policy";
  /** False while the library is empty: then its one empty state stands for the page, and nothing required adds another. */
  hasPolicies: boolean;
  canAct: boolean;
  /** ID of the explanation describing why row actions are disabled (kept in props for caller parity). */
  disabledDescribedBy?: string;
  /**
   * The control a row's flow just created. Its row keeps the identity of the row the flow was opened from, so the row
   * stays on the page, the opener stays the same button, and the drawer's focus return lands on its menu trigger.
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
  const listed: ListedRow[] = state.status === "ready" ? [
    ...state.rows.map((row): ListedRow => ({
      id: row.controlId === createdFromRow?.controlId ? `entry:${createdFromRow.entryId}` : `control:${row.controlId}`, kind: "adopted", row,
    })),
    ...state.notAdopted.map((policy): ListedRow => ({ id: `entry:${policy.starterEntryId}`, kind: "not_adopted", policy })),
  ] : [];
  const missing = listed.filter((item) => item.kind === "not_adopted" || item.row.status === "missing").length;
  const adopted = (item: ListedRow) => (item.kind === "adopted" ? item.row : undefined);
  const action = (item: ListedRow) => {
    const templateId = item.kind === "not_adopted" ? templateOf({ starterEntryId: item.policy.starterEntryId })
      : item.row.status === "missing" && item.row.policies.length === 0 ? templateOf({ controlId: item.row.controlId }) : undefined;
    return (
      <RequiredPolicyMenu
        item={item}
        actionLabel={actionLabel}
        canAct={canAct}
        templateId={templateId}
        onAct={onAct}
        onAddStarter={onAddStarter}
        onUseTemplate={onUseTemplate}
      />
    );
  };
  const control = (item: ListedRow) => (item.kind === "adopted"
    ? <RequiredFor title={item.row.title} needs={item.row.needs} requirements={item.row.requirements} />
    : <RequiredFor title={item.policy.title} needs={item.policy.needs} requirements={item.policy.requirements} />);
  // Fits the 960 px column cleanly: single hover/focus-revealed "⋯" menu with hidden Actions header (R5).
  const wide: TableColumn<ListedRow>[] = [
    { key: "control", header: "Required policy", width: proportional(3.4, { minWidth: 0 }), renderCell: control },
    { key: "policy", header: "Linked policy", width: proportional(1.4, { minWidth: 0 }), renderCell: (item) => <LinkedPolicy row={adopted(item)} /> },
    { key: "status", header: "Status", width: proportional(1.0, { minWidth: 0 }), renderCell: (item) => <RowStatus row={adopted(item)} /> },
    { key: "nextReview", header: "Next review", width: pixel(132), renderCell: (item) => <NextReview row={adopted(item)} /> },
    { key: "action", header: <VisuallyHidden>Actions</VisuallyHidden>, width: pixel(56), align: "end", renderCell: action },
  ];
  const stacked: TableColumn<ListedRow>[] = [{
    key: "control", header: "Required policy", width: proportional(1),
    renderCell: (item) => {
      const listedFor = item.kind === "adopted" ? item.row : item.policy;
      return (
        <StackedRequiredPolicy title={listedFor.title} needs={listedFor.needs} requirements={listedFor.requirements}
          row={adopted(item)} actions={action(item)} />
      );
    },
  }];

  if (state.status === "ready" && listed.length === 0 && !hasPolicies) return null;

  return (
    <Region title="Required policies" headingId="required-policies-heading"
      meta={listed.length > 0 ? `${listed.length} listed · ${missing} missing` : undefined}
      description="Policies the active frameworks ask for. A policy counts once a revision is in force and it is linked to the control.">
      {state.status === "loading" && (
        <RegionSkeleton label="Loading required policies" rows={2} />
      )}
      {state.status === "error" && (
        <PageFailure
          kind="load"
          headingLevel={3}
          title="Could not load the required policies."
          onRetry={onRetry}
        />
      )}
      {state.status === "ready" && listed.length === 0 && (
        <EmptyState title="No required policies yet" headingLevel={3} isCompact
          description="Policies appear here once a framework that lists policies is active." />
      )}
      {listed.length > 0 && (
        <RegisterTable
          kind="records"
          aria-label="Required by the active frameworks"
          data={listed}
          idKey="id"
          emptyState={false}
          columns={wide}
          narrowColumns={stacked}
        />
      )}
    </Region>
  );
}
