import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import { requirementGroups, type LinkedRequirement, type PolicyNeed, type RequiredPolicy } from "./linksTransport";
import { stackedRegisterQuery, useNarrowViewport } from "./useNarrowViewport";

export type RequiredPoliciesState =
  | { status: "loading" }
  | { status: "error" }
  | { status: "ready"; rows: RequiredPolicy[] };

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

/** The policy, why each active framework lists it, and the control it is linked through. */
function RequiredFor({ row }: { row: RequiredPolicy }) {
  return (
    <VStack gap={1}>
      <Text as="span" weight="semibold" dir="auto">{row.title}</Text>
      <Text as="span" type="supporting">
        {row.needs.map((need, index) => (
          <span key={`${need.framework}/${need.edition}`}>{index > 0 && " · "}{need.packName}: {needLabels[need.need]}</span>
        ))}
      </Text>
      {row.controlTitle !== row.title && (
        <Text as="span" type="supporting" color="secondary" dir="auto">Control: {row.controlTitle}</Text>
      )}
      <RequirementCodes requirements={row.requirements} />
    </VStack>
  );
}

function RowStatus({ row }: { row: RequiredPolicy }) {
  const source = row.policies[0]?.policy;
  const revision = row.status !== "missing" && source?.inForceRevision ? `Revision ${source.inForceRevision}` : undefined;
  return <LifecycleText kind="required_policy" state={row.status} detail={revision} />;
}

function LinkedPolicy({ row }: { row: RequiredPolicy }) {
  const [first, ...others] = row.policies;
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

function NextReview({ row }: { row: RequiredPolicy }) {
  const source = row.policies[0]?.policy;
  if (!source) return <Text as="span" type="supporting">No review date</Text>;
  return <PolicyNextReview policy={source} />;
}

/**
 * The policies the active frameworks' packs list: one row per policy, on the adopted starter control that carries it,
 * with why each framework lists it, the policy linked to it and whether a revision of that policy is in force.
 */
export default function RequiredPolicies({ state, actionLabel, canAct, onAct, onRetry }: {
  state: RequiredPoliciesState;
  /** `Link policy` when the library has policies, `New policy` when it has none. */
  actionLabel: "Link policy" | "New policy";
  canAct: boolean;
  onAct: (row: RequiredPolicy) => void;
  onRetry: () => void;
}) {
  const narrow = useNarrowViewport(stackedRegisterQuery);
  const rows = state.status === "ready" ? state.rows : [];
  const missing = rows.filter((row) => row.status === "missing").length;
  const action = (row: RequiredPolicy) => row.status === "missing"
    ? <Button label={actionLabel} variant="secondary" size="sm" isDisabled={!canAct} onClick={() => onAct(row)} />
    : null;
  const control = (row: RequiredPolicy) => <RequiredFor row={row} />;
  const wide: TableColumn<RequiredPolicy>[] = [
    { key: "control", header: "Required policy", width: proportional(2, { minWidth: 200 }), renderCell: control },
    { key: "policy", header: "Linked policy", width: proportional(2, { minWidth: 180 }), renderCell: (row) => <LinkedPolicy row={row} /> },
    { key: "status", header: "Status", width: proportional(1, { minWidth: 160 }), renderCell: (row) => <RowStatus row={row} /> },
    { key: "nextReview", header: "Next review", width: pixel(200), renderCell: (row) => <NextReview row={row} /> },
    { key: "action", header: "Action", width: pixel(140), renderCell: action },
  ];
  const stacked: TableColumn<RequiredPolicy>[] = [{
    key: "control", header: "Required policy", width: proportional(1),
    renderCell: (row) => (
      <VStack gap={2} hAlign="start">
        {control(row)}
        <RowStatus row={row} />
        <LinkedPolicy row={row} />
        {row.policies[0]?.policy.inForceRevision != null && (
          <Text as="span" type="supporting">Next review <NextReview row={row} /></Text>
        )}
        {action(row)}
      </VStack>
    ),
  }];

  return (
    <Region title="Required policies" headingId="required-policies-heading"
      meta={state.status === "ready" && rows.length > 0 ? `${rows.length} required · ${missing} missing` : undefined}
      description="Policies the active frameworks ask for. A policy counts once a revision is in force and it is linked to the control.">
      {state.status === "loading" && (
        <VStack gap={2} aria-busy="true">
          <VisuallyHidden role="status">Loading required policies</VisuallyHidden>
          <Skeleton width="100%" height="var(--spacing-16)" radius={1} />
        </VStack>
      )}
      {state.status === "error" && (
        <Banner status="error" role="alert" title="Could not load the required policies."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      )}
      {state.status === "ready" && rows.length === 0 && (
        <EmptyState title="No required policies yet" headingLevel={3} isCompact
          description="Policies appear here once a framework that lists policies is active and the starter control for each policy is adopted." />
      )}
      {state.status === "ready" && rows.length > 0 && (
        <Panel layout="flush">
          <Table aria-label="Required by the active frameworks" data={rows} idKey="controlId" density="compact" emptyState={false}
            columns={narrow ? stacked : wide} />
        </Panel>
      )}
    </Region>
  );
}
