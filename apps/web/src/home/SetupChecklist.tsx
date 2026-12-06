import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { Fact } from "../ui/Fact";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { RowWithAction } from "../ui/RowWithAction";
import { SetupStageText, type SetupStageState } from "../ui/status/SetupStageText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { WorkspaceView } from "../workspace-session/types";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";
import {
  rememberedComplete,
  rememberComplete,
  setupChecklistQuery,
  STAGE_KEYS,
  type SetupChecklist as Checklist,
  type SetupCount,
  type SetupStage,
  type SetupStep,
  type StageKey,
  type StepKey,
} from "./setupChecklist";

const HEADING_ID = "home-setup-heading";

const stageTitles: Record<StageKey, string> = {
  frameworks_and_scope: "Frameworks and scope",
  controls_and_owners: "Controls and owners",
  policies: "Policies",
  evidence: "Evidence",
  people: "People",
  systems: "Systems",
  vendors: "Vendors",
  risks: "Risks",
  audit: "Audit",
};

/**
 * What each step counts: the noun after "n of m" for one and for several, and what it reads while there is nothing to
 * count. A step with nothing to count is still to do, so it never reads as if nothing were required.
 */
const stepWords: Record<StepKey, { one: string; several: string; none: string; noneMapped?: string }> = {
  frameworks_active: { one: "framework active", several: "frameworks active", none: "No framework to activate" },
  scope_recorded: {
    one: "scope kind recorded: systems, entities, environments",
    several: "scope kinds recorded: systems, entities, environments",
    none: "No scope kind",
  },
  applicability_recorded: {
    one: "control in the latest statement of applicability",
    several: "controls in the latest statement of applicability",
    none: "No control in a statement yet",
  },
  requirements_mapped: { one: "requirement has a control", several: "requirements have a control", none: "No requirement to map yet" },
  owners_assigned: { one: "control has an owner", several: "controls have an owner", none: "No control yet" },
  reviews_scheduled: {
    one: "applicable control has a next review date",
    several: "applicable controls have a next review date",
    none: "No applicable control yet",
  },
  policies_in_force: {
    one: "policy in force",
    several: "policies in force",
    none: "No policy to count until controls are mapped",
    noneMapped: "Mapped controls have no linked policy yet",
  },
  evidence_collected: {
    one: "required evidence document collected",
    several: "required evidence documents collected",
    none: "No evidence document to count until controls are mapped",
    noneMapped: "Mapped controls have no evidence item yet",
  },
  policies_acknowledged: {
    one: "policy acknowledgement recorded",
    several: "policy acknowledgements recorded",
    none: "No policy assigned for acknowledgement yet",
  },
  training_completed: { one: "Training", several: "Training", none: "Training" },
  connectors_working: { one: "connector working", several: "connectors working", none: "No connector set up yet" },
  vendors_tiered: { one: "vendor tiered", several: "vendors tiered", none: "No vendor listed yet" },
  risks_assessed: { one: "risk assessed and treated", several: "risks assessed and treated", none: "No risk recorded yet" },
  risks_approved: { one: "Risk approval", several: "Risk approval", none: "Risk approval" },
  auditor_invited: { one: "engagement has an auditor", several: "engagements have an auditor", none: "No engagement yet" },
  auditor_request_list_ready: { one: "Auditor request list", several: "Auditor request list", none: "Auditor request list" },
};

/** The steps a framework judges: with none active they wait for one. */
const frameworkSteps: ReadonlySet<StepKey> = new Set<StepKey>(["requirements_mapped", "policies_in_force", "evidence_collected"]);

/**
 * When more than one framework is active, a framework step summarizes how many frameworks are complete rather than
 * listing each framework in the stage row; the per-framework detail stays on the page the stage opens.
 */
const multiFrameworkWords: Partial<Record<StepKey, string>> = {
  requirements_mapped: "frameworks with all requirements mapped",
  policies_in_force: "frameworks with all policies in force",
  evidence_collected: "frameworks with all required evidence collected",
};

/** One action: the page where the work is done, and who does it for a member whose capabilities do not reach it. */
type Action = { label: string; view: WorkspaceView; href: string; otherRole?: string };

function frameworksAction(): Action {
  return { label: "Activate a framework", view: "frameworks", href: workspaceHref("frameworks") };
}

function isCountDone(count: SetupCount) {
  return count.total > 0 && count.done === count.total;
}

/** Every count of a framework step that is not done: nothing to count yet, or fewer done than counted. */
function openCounts(step: SetupStep) {
  return step.counts.filter((count) => count.framework && !isCountDone(count));
}

function findStep(checklist: Checklist, key: StepKey) {
  return checklist.stages.flatMap((stage) => stage.steps).find((step) => step.key === key);
}

/** Whether the workspace has a control yet: with none, a shipped framework starts from its starter controls. */
function hasControls(checklist: Checklist) {
  const owners = findStep(checklist, "owners_assigned");
  return Boolean(owners?.counts.some((count) => count.total > 0));
}

/**
 * The work that comes first for a framework step: adopting starter controls while the workspace has none and a shipped
 * pack is open, opening the one open pack when only one remains, or opening Frameworks when several are open.
 */
function controlsFirst(checklist: Checklist, open: SetupCount[]): Action {
  if (!hasControls(checklist) && (open.length === 0 || open.some((count) => count.framework?.origin !== "custom"))) {
    return { label: "Add starter controls", view: "controls", href: workspaceHref("controls", { starter: "frameworks" }) };
  }
  const single = open.length === 1 ? open[0]?.framework : undefined;
  return { label: "Map controls", view: "frameworks", href: single ? packHref(single) : workspaceHref("frameworks") };
}

function sameFramework(a: SetupCount["framework"], b: SetupCount["framework"]) {
  return Boolean(a && b && a.origin === b.origin && a.framework === b.framework && a.edition === b.edition);
}

/** Whether any requirement of this active framework already has a mapped control. */
function hasMappedControls(checklist: Checklist, framework: SetupCount["framework"]) {
  const mapped = findStep(checklist, "requirements_mapped");
  const entry = mapped?.counts.find((count) => sameFramework(count.framework, framework));
  return Boolean(entry && entry.done > 0);
}

/** The action of a step a framework judges: opens the single open framework, or the register when several are open. */
function frameworkStepAction(step: SetupStep, checklist: Checklist): Action {
  const open = openCounts(step);
  if (step.key === "requirements_mapped" || open.length === 0) return controlsFirst(checklist, open);
  if (open.every((count) => count.total === 0)) {
    if (!open.some((count) => hasMappedControls(checklist, count.framework))) return controlsFirst(checklist, open);
    if (step.key === "policies_in_force") return { label: "Link a policy", view: "policies", href: workspaceHref("policies") };
    return { label: "Add evidence items", view: "controls", href: workspaceHref("controls") };
  }
  if (step.key === "policies_in_force") return { label: "Publish policies", view: "policies", href: workspaceHref("policies") };
  const single = open.length === 1 ? open[0]?.framework : undefined;
  return {
    label: "Collect evidence",
    view: "frameworks",
    href: single ? packHref(single, undefined, "documents") : workspaceHref("frameworks"),
  };
}

/** Whether a step over the workspace already counts records: its action then finishes them instead of adding more. */
function counts(step: SetupStep) {
  return step.counts.some((count) => count.total > 0);
}

/** The one action of a step: the page where its work is done. */
function actionOf(step: SetupStep, checklist: Checklist): Action {
  if (frameworkSteps.has(step.key)) return step.counts.length === 0 ? frameworksAction() : frameworkStepAction(step, checklist);
  switch (step.key) {
    case "frameworks_active":
      return frameworksAction();
    case "scope_recorded":
      return { label: "Record program scope", view: "program-scope", href: workspaceHref("program-scope") };
    case "applicability_recorded":
      return { label: "Record applicability", view: "applicability-statements", href: workspaceHref("applicability-statements") };
    case "owners_assigned":
      return { label: "Assign owners", view: "controls", href: workspaceHref("controls") };
    case "reviews_scheduled":
      return { label: "Schedule reviews", view: "controls", href: workspaceHref("controls") };
    case "policies_acknowledged":
      return counts(step)
        ? { label: "Review acknowledgements", view: "policies", href: workspaceHref("policies") }
        : { label: "Assign policies", view: "policies", href: workspaceHref("policies") };
    case "connectors_working":
      return counts(step)
        ? { label: "Check connectors", view: "connectors", href: workspaceHref("connectors"), otherRole: "An administrator checks connectors." }
        : { label: "Connect a source", view: "connectors", href: workspaceHref("connectors"), otherRole: "An administrator connects sources." };
    case "vendors_tiered":
      return counts(step)
        ? { label: "Tier vendors", view: "vendors", href: workspaceHref("vendors") }
        : { label: "Add vendors", view: "vendors", href: workspaceHref("vendors") };
    case "risks_assessed":
      return { label: "Assess risks", view: "risk-register", href: workspaceHref("risk-register") };
    case "auditor_invited":
      return counts(step)
        ? { label: "Invite an auditor", view: "engagements", href: workspaceHref("engagements") }
        : { label: "Create an engagement", view: "engagements", href: workspaceHref("engagements") };
    default:
      return frameworksAction();
  }
}

function countText(step: SetupStep, count: SetupCount, checklist: Checklist) {
  const words = stepWords[step.key];
  if (count.total === 0) {
    if (words.noneMapped && hasMappedControls(checklist, count.framework)) return words.noneMapped;
    return words.none;
  }
  return `${count.done} of ${count.total} ${count.total === 1 ? words.one : words.several}`;
}

/**
 * One fact per step so every stage reads in three layers at most whatever the number of active frameworks.
 * When several frameworks are active, a framework step summarizes how many frameworks are complete; the
 * per-framework detail stays on the page the stage opens.
 */
function stepFacts(step: SetupStep, checklist: Checklist): string[] {
  const words = stepWords[step.key];
  if (step.state === "not_available") return [`${words.several}: not available yet`];
  if (step.counts.length === 0) return ["Waits for an active framework"];
  const [only] = step.counts;
  if (step.counts.length === 1 && only) return [countText(step, only, checklist)];
  const summaryNoun = multiFrameworkWords[step.key] ?? words.several;
  if (step.counts.every((count) => count.total === 0)) {
    if (words.noneMapped && step.counts.every((count) => hasMappedControls(checklist, count.framework))) {
      return [words.noneMapped];
    }
    if (!step.counts.some((count) => hasMappedControls(checklist, count.framework))) {
      return [words.none];
    }
    return [`0 of ${step.counts.length} ${summaryNoun}`];
  }
  const done = step.counts.filter(isCountDone).length;
  return [`${done} of ${step.counts.length} ${summaryNoun}`];
}

function isOpen(step: SetupStep) {
  return step.state === "to_do";
}

function stageState(stage: SetupStage): SetupStageState {
  const available = stage.steps.filter((step) => step.state !== "not_available");
  if (available.every((step) => step.state === "done")) return "done";
  const started = available.some((step) => step.state === "done" || step.counts.some((count) => count.done > 0));
  return started ? "in_progress" : "not_started";
}

function StageRow({ stage, checklist, access }: { stage: SetupStage; checklist: Checklist; access: WorkspaceAccess }) {
  const open = stage.steps.find(isOpen);
  const action = open && actionOf(open, checklist);
  const facts = stage.steps.flatMap((step) => stepFacts(step, checklist));
  const title = stageTitles[stage.key];
  const headingId = `setup-stage-${stage.key}`;
  const summary = (
    <VStack gap={0.5}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text as="span" type="label" id={headingId}>{title}</Text>
        <SetupStageText state={stageState(stage)} />
      </HStack>
      <Text type="supporting" color="secondary" hasTabularNumbers className="oc-facts-line">
        {facts.map((fact, index) => <Fact key={index}>{fact}</Fact>)}
      </Text>
    </VStack>
  );
  const act = action && (lacksViewCapability(access, action.view)
    ? <Text type="supporting" color="secondary">{action.otherRole ?? "An operator with access to it does this."}</Text>
    : <Link href={action.href} hasUnderline>{action.label}</Link>);
  return (
    <li aria-labelledby={headingId}>
      <RowWithAction summary={summary} action={act} />
    </li>
  );
}

/** While the checklist loads: its framed rows, one per stage, so nothing below moves when it arrives. */
function PendingRows() {
  return (
    <Panel as="ol" layout="rows" aria-busy="true" aria-label="Loading the setup checklist">
      {STAGE_KEYS.map((key) => (
        <li key={key}>
          <RowWithAction
            summary={(
              <VStack gap={0.5}>
                <Skeleton width="8rem" height="var(--spacing-5)" radius={1} />
                <Skeleton width="60%" height="var(--spacing-4)" radius={1} />
              </VStack>
            )}
          />
        </li>
      ))}
    </Panel>
  );
}

/**
 * The checklist's read. Only a refused session asks the workspace to check it again; an answer that is not a checklist
 * takes the checklist away and leaves the rest of Home alone.
 */
function useSetupChecklist(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const checklist = useQuery(setupChecklistQuery(access));
  const refused = checklist.error instanceof ApiError && (checklist.error.status === 401 || checklist.error.status === 403)
    ? checklist.error
    : undefined;
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);
  const complete = checklist.data?.complete;
  useEffect(() => {
    if (complete !== undefined) rememberComplete(access, complete);
  }, [access, complete]);
  const withdrawn = Boolean(checklist.error && isScopeFailure(checklist.error));
  const failed = checklist.isError && !withdrawn;
  const { refetch } = checklist;
  const retry = useCallback(() => void refetch(), [refetch]);
  // A completed workspace shows no checklist, so a failed refresh of it has no heading to point the banner at.
  useHomeRead("checklist", { failed: failed && !complete, hasResult: Boolean(checklist.data), retry });
  return {
    data: checklist.data,
    failed,
    withdrawn,
    loadedAt: checklist.dataUpdatedAt ? new Date(checklist.dataUpdatedAt).toISOString() : undefined,
  };
}

/**
 * The setup checklist (IAN-147): the stages of a first audit, each counted from the workspace's records with one action
 * that opens the page where its work is done. Home shows it while a step is still to do, and goes back to its queue once
 * every step that can be done is.
 */
export default function SetupChecklist({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { data, failed, withdrawn, loadedAt } = useSetupChecklist(access, onAccessChange);
  // A workspace that completed its checklist when Home last read it does not show a loading checklist first.
  if (withdrawn || data?.complete || (!data && !failed && rememberedComplete(access))) return null;
  const stages = data?.stages ?? [];
  const done = stages.filter((stage) => stage.steps.every((step) => step.state !== "to_do")).length;
  const frameworkActive = Boolean(data && findStep(data, "frameworks_active")?.counts.some((count) => count.done > 0));
  return (
    <Region
      title="Setup checklist"
      headingId={HEADING_ID}
      meta={data && metaLine([
        `${done} of ${stages.length} stages done`,
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      description="Each stage is counted from what the workspace records, and opens the page where its work is done."
      actions={frameworkActive ? <Link href={workspaceHref("frameworks")} hasUnderline>View readiness</Link> : undefined}
    >
      {!data ? (
        failed ? (
          <Text type="body" color="secondary">Not available</Text>
        ) : (
          <PendingRows />
        )
      ) : (
        <Panel as="ol" layout="rows" aria-labelledby={HEADING_ID}>
          {stages.map((stage) => <StageRow key={stage.key} stage={stage} checklist={data} access={access} />)}
        </Panel>
      )}
    </Region>
  );
}
