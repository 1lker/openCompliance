import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Mark } from "../ui/marks/Mark";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import {
  requirementGroups, type LinkedRequirement, type PolicyNeed, type RequiredPolicy, type RequiredPolicyList,
  type RequiredPolicyNeed, type UnadoptedRequiredPolicy,
} from "./linksTransport";
import { useNarrowViewport } from "./useNarrowViewport";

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
      {requirementGroups(requirements).map((group, index) => (
        <span key={group.key}>{index > 0 && " · "}{group.packName}: {group.identifiers.join(", ")}</span>
      ))}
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

/** The policy name and one line per active framework requirement, with its mark. */
function RequiredFor({ title, needs, requirements }: {
  title: string;
  needs: RequiredPolicyNeed[];
  requirements: LinkedRequirement[];
}) {
  const lines = frameworkLines(needs, requirements);
  return (
    <VStack gap={1}>
      <Text as="span" weight="semibold" dir="auto">{title}</Text>
      {lines.map((line) => (
        <Mark key={line.key} kind="framework" id={line.framework}>
          <Text as="span" type="supporting" color="primary">{line.packName}</Text>
          {(line.need || line.identifiers.length > 0) && (
            <Text as="span" type="supporting" color="secondary">
              {line.need && ` · ${needLabels[line.need]}`}
              {line.identifiers.length > 0 && ` · ${line.identifiers.join(", ")}`}
            </Text>
          )}
        </Mark>
      ))}
    </VStack>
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
  if (!first) return <Text as="span" type="supporting" color="secondary">No policy linked</Text>;
  const { acknowledgements, policy } = first;
  return (
    <VStack gap={1}>
      <Text as="span" weight="semibold" dir="auto">{policy.title}</Text>
      {policy.state !== "in_force" && <PolicyStatus state={policy.state} revision={policy.currentRevision} />}
      {acknowledgements && (
        <Text as="span" type="supporting" color="secondary">
          {acknowledgements.assigned === 0 ? "No acknowledgements assigned"
            : `${acknowledgements.acknowledged} of ${acknowledgements.assigned} acknowledged`}
        </Text>
      )}
      {others.length > 0 && (
        <Text as="span" type="supporting" color="secondary">and {others.length} more linked {others.length === 1 ? "policy" : "policies"}</Text>
      )}
    </VStack>
  );
}

function NextReview({ row }: { row: RequiredPolicy | undefined }) {
  const source = row?.policies[0]?.policy;
  if (!source) return <Text as="span" type="supporting">No review date</Text>;
  return <PolicyNextReview policy={source} />;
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
  /**
   * The control a row's flow just created. Its row keeps the identity of the row the flow was opened from, so the row
   * stays on the page, the opener stays the same button, and the drawer's focus return lands on its new action.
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
  onUseTemplate: (templateId: string, opener: HTMLButtonElement) => void;
  onRetry: () => void;
}) {
  const narrow = useNarrowViewport();
  const listed: ListedRow[] = state.status === "ready" ? [
    ...state.rows.map((row): ListedRow => ({
      id: row.controlId === createdFromRow?.controlId ? `entry:${createdFromRow.entryId}` : `control:${row.controlId}`, kind: "adopted", row,
    })),
    ...state.notAdopted.map((policy): ListedRow => ({ id: `entry:${policy.starterEntryId}`, kind: "not_adopted", policy })),
  ] : [];
  const missing = listed.filter((item) => item.kind === "not_adopted" || item.row.status === "missing").length;
  const adopted = (item: ListedRow) => (item.kind === "adopted" ? item.row : undefined);
  // A stacked row gives its actions the full width (DESIGN.md 4.8), side by side when there are two.
  const fullWidth = narrow ? "100%" : undefined;
  const action = (item: ListedRow) => {
    const templateId = item.kind === "not_adopted" ? templateOf({ starterEntryId: item.policy.starterEntryId })
      : item.row.status === "missing" && item.row.policies.length === 0 ? templateOf({ controlId: item.row.controlId }) : undefined;
    const main = item.kind === "not_adopted"
      ? <Button label="Add control" variant="ghost" size="sm" width={fullWidth} isDisabled={!canAct}
        onClick={(event) => onAddStarter(item.policy.starterEntryId, event.currentTarget)} />
      : item.row.status === "missing"
        ? <Button label={actionLabel} variant="ghost" size="sm" width={fullWidth} isDisabled={!canAct} onClick={() => onAct(item.row)} />
        : null;
    if (main === null) return null;
    return (
      <HStack gap={1} wrap={narrow ? "nowrap" : "wrap"} vAlign="center" width={fullWidth}>
        {main}
        {templateId !== undefined && (
          <Button label="Use template" variant="ghost" size="sm" width={fullWidth} isDisabled={!canAct}
            onClick={(event) => onUseTemplate(templateId, event.currentTarget)} />
        )}
      </HStack>
    );
  };
  const control = (item: ListedRow) => (item.kind === "adopted"
    ? <RequiredFor title={item.row.title} needs={item.row.needs} requirements={item.row.requirements} />
    : <RequiredFor title={item.policy.title} needs={item.policy.needs} requirements={item.policy.requirements} />);
  // Every column shares the width in proportion with minWidth 0, so all five fit from 640 px up without sideways scroll.
  // The shares leave the linked policy, its status and the action room to read at a register's width beside a rail, where
  // the table is about 715 px wide; the first column wraps its framework lines instead.
  const wide: TableColumn<ListedRow>[] = [
    { key: "control", header: "Required policy", width: proportional(3, { minWidth: 0 }), renderCell: control },
    { key: "policy", header: "Linked policy", width: proportional(2, { minWidth: 0 }), renderCell: (item) => <LinkedPolicy row={adopted(item)} /> },
    { key: "status", header: "Status", width: proportional(1.6, { minWidth: 0 }), renderCell: (item) => <RowStatus row={adopted(item)} /> },
    { key: "nextReview", header: "Next review", width: proportional(1.25, { minWidth: 0 }), renderCell: (item) => <NextReview row={adopted(item)} /> },
    { key: "action", header: "Action", width: proportional(2.1, { minWidth: 0 }), renderCell: action },
  ];
  const stacked: TableColumn<ListedRow>[] = [{
    key: "control", header: "Required policy", width: proportional(1),
    renderCell: (item) => (
      <VStack gap={2} hAlign="start">
        {control(item)}
        <RowStatus row={adopted(item)} />
        <LinkedPolicy row={adopted(item)} />
        {adopted(item)?.policies[0]?.policy.inForceRevision != null && (
          <Text as="span" type="supporting">Next review <NextReview row={adopted(item)} /></Text>
        )}
        {action(item)}
      </VStack>
    ),
  }];

  if (state.status === "ready" && listed.length === 0 && !hasPolicies) return null;

  return (
    <Region title="Required policies" headingId="required-policies-heading"
      meta={listed.length > 0 ? `${listed.length} listed · ${missing} missing` : undefined}
      description="Policies the active frameworks ask for. A policy counts once a revision is in force and it is linked to the control.">
      {state.status === "loading" && (
        <VStack gap={2} aria-busy="true">
          <VisuallyHidden role="status">Loading required policies</VisuallyHidden>
          <Skeleton width="100%" height="var(--spacing-12)" radius={1} />
        </VStack>
      )}
      {state.status === "error" && (
        <Banner status="error" role="alert" title="Could not load the required policies."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      )}
      {state.status === "ready" && listed.length === 0 && (
        <EmptyState title="No required policies yet" headingLevel={3} isCompact
          description="Policies appear here once a framework that lists policies is active." />
      )}
      {listed.length > 0 && (
        <Panel layout="flush">
          <Table aria-label="Required by the active frameworks" data={listed} idKey="id" density="compact" emptyState={false}
            columns={narrow ? stacked : wide} />
        </Panel>
      )}
    </Region>
  );
}
