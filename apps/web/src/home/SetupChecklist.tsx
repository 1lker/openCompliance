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
import { useIsNarrow } from "../my-work/useIsNarrow";
import { workspaceHref } from "../routes/paths";
import { Fact } from "../ui/Fact";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { StatusMark } from "../ui/status/StatusMark";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { WorkspaceView } from "../workspace-session/types";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";
import {
  setupChecklistQuery,
  type SetupChecklist as Checklist,
  type SetupCount,
  type SetupStage,
  type SetupStep,
  type StageKey,
  type StepKey,
} from "./setupChecklist";

const HEADING_ID = "home-setup-heading";
const PENDING_ROWS = [0, 1, 2];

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

/** What each step counts: the noun after "n of m", and what it reads while there is nothing to count. */
const stepWords: Record<StepKey, { counted: string; none: string }> = {
  frameworks_active: { counted: "frameworks active", none: "No framework to activate" },
  scope_recorded: { counted: "scope kinds recorded: systems, entities, environments", none: "No scope kind" },
  applicability_recorded: { counted: "controls in the latest statement of applicability", none: "No control in a statement yet" },
  requirements_mapped: { counted: "requirements have a control", none: "No requirement yet" },
  owners_assigned: { counted: "controls have an owner", none: "No control yet" },
  policies_in_force: { counted: "required policies in force", none: "No policy required" },
  evidence_collected: { counted: "required evidence documents collected", none: "No evidence document required" },
  policies_acknowledged: { counted: "policy acknowledgements recorded", none: "No policy assigned for acknowledgement yet" },
  training_completed: { counted: "Training", none: "Training" },
  connectors_working: { counted: "connectors working", none: "No connector set up yet" },
  vendors_tiered: { counted: "vendors tiered", none: "No vendor listed yet" },
  risks_assessed: { counted: "risks assessed and treated", none: "No risk recorded yet" },
  risks_approved: { counted: "Risk approval", none: "Risk approval" },
  auditor_invited: { counted: "engagements have an auditor", none: "No engagement yet" },
};

/** The steps a framework judges: with none active they wait for one. */
const frameworkSteps: ReadonlySet<StepKey> = new Set(["requirements_mapped", "policies_in_force", "evidence_collected"]);

type Action = { label: string; view: WorkspaceView; href: string };

function frameworksAction(): Action {
  return { label: "Activate a framework", view: "frameworks", href: workspaceHref("frameworks") };
}

/** The first framework count of a step that is not done yet. */
function firstOpen(step: SetupStep) {
  return step.counts.find((count) => count.done < count.total && count.framework)?.framework;
}

/** The one action of a step: the page where its work is done. */
function actionOf(step: SetupStep, checklist: Checklist): Action {
  if (frameworkSteps.has(step.key) && step.counts.length === 0) return frameworksAction();
  switch (step.key) {
    case "frameworks_active":
      return frameworksAction();
    case "scope_recorded":
      return { label: "Record program scope", view: "program-scope", href: workspaceHref("program-scope") };
    case "applicability_recorded":
      return { label: "Record applicability", view: "applicability-statements", href: workspaceHref("applicability-statements") };
    case "requirements_mapped": {
      const owners = findStep(checklist, "owners_assigned");
      if (!owners || owners.counts.every((count) => count.total === 0)) {
        return { label: "Add starter controls", view: "controls", href: workspaceHref("controls", { starter: "frameworks" }) };
      }
      return { label: "Map controls", view: "frameworks", href: packHref(firstOpen(step)) };
    }
    case "owners_assigned":
      return { label: "Assign owners", view: "controls", href: workspaceHref("controls") };
    case "policies_in_force":
      return { label: "Publish policies", view: "policies", href: workspaceHref("policies") };
    case "evidence_collected":
      return { label: "Collect evidence", view: "frameworks", href: packHref(firstOpen(step), undefined, "documents") };
    case "policies_acknowledged":
      return { label: "Assign policies", view: "policies", href: workspaceHref("policies") };
    case "connectors_working":
      return { label: "Connect a source", view: "connectors", href: workspaceHref("connectors") };
    case "vendors_tiered":
      return { label: "Add vendors", view: "vendors", href: workspaceHref("vendors") };
    case "risks_assessed":
      return { label: "Assess risks", view: "risk-register", href: workspaceHref("risk-register") };
    case "auditor_invited":
      return { label: "Create an engagement", view: "engagements", href: workspaceHref("engagements") };
    case "training_completed":
    case "risks_approved":
      return frameworksAction();
  }
}

function findStep(checklist: Checklist, key: StepKey) {
  return checklist.stages.flatMap((stage) => stage.steps).find((step) => step.key === key);
}

/** Who does a step the member's capabilities do not reach. */
const otherRole: Partial<Record<WorkspaceView, string>> = {
  connectors: "An administrator connects sources.",
};

function countText(step: SetupStep, count: SetupCount, several: boolean) {
  const words = stepWords[step.key];
  const prefix = several && count.framework ? `${count.framework.name}: ` : "";
  if (count.total === 0) return `${prefix}${words.none}`;
  return `${prefix}${count.done} of ${count.total} ${words.counted}`;
}

/** One fact per count of a step; a step a framework judges waits for one while none is active. */
function stepFacts(step: SetupStep) {
  if (step.state === "not_available") return [`${stepWords[step.key].counted}: not available yet`];
  if (step.counts.length === 0) return ["Waits for an active framework"];
  const several = step.counts.length > 1;
  return step.counts.map((count) => countText(step, count, several));
}

function isOpen(step: SetupStep) {
  return step.state === "to_do";
}

function stageMark(stage: SetupStage) {
  const available = stage.steps.filter((step) => step.state !== "not_available");
  if (available.every((step) => step.state === "done")) return <StatusMark form="done" label="Done" />;
  const started = available.some((step) => step.state === "done" || step.counts.some((count) => count.done > 0));
  return started ? <StatusMark form="progress" label="In progress" /> : <StatusMark form="plain" label="Not started" />;
}

function StageRow({ stage, checklist, access }: { stage: SetupStage; checklist: Checklist; access: WorkspaceAccess }) {
  const narrow = useIsNarrow();
  const open = stage.steps.find(isOpen);
  const action = open && actionOf(open, checklist);
  const facts = stage.steps.flatMap(stepFacts);
  const title = stageTitles[stage.key];
  const headingId = `setup-stage-${stage.key}`;
  const summary = (
    <VStack gap={0.5}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text as="span" type="label" id={headingId}>{title}</Text>
        {stageMark(stage)}
      </HStack>
      <Text type="supporting" color="secondary" hasTabularNumbers className="oc-facts-line">
        {facts.map((fact) => <Fact key={fact}>{fact}</Fact>)}
      </Text>
    </VStack>
  );
  const act = action && (lacksViewCapability(access, action.view)
    ? <Text type="supporting" color="secondary">{otherRole[action.view] ?? "An operator with access to it does this."}</Text>
    : <Link href={action.href} hasUnderline aria-describedby={headingId}>{action.label}</Link>);
  return (
    <li aria-labelledby={headingId}>
      {narrow ? (
        <VStack gap={1.5}>{summary}{act}</VStack>
      ) : (
        <HStack gap={3} justify="between" vAlign="center">
          {summary}
          {act}
        </HStack>
      )}
    </li>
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
  const withdrawn = Boolean(checklist.error && isScopeFailure(checklist.error));
  const failed = checklist.isError && !withdrawn;
  const { refetch } = checklist;
  const retry = useCallback(() => void refetch(), [refetch]);
  useHomeRead("checklist", { failed, hasResult: Boolean(checklist.data), retry });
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
  if (withdrawn || data?.complete) return null;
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
          <VStack gap={2} aria-busy="true" aria-label="Loading the setup checklist">
            {PENDING_ROWS.map((row) => <Skeleton key={row} height="var(--spacing-10)" />)}
          </VStack>
        )
      ) : (
        <Panel as="ol" layout="rows" aria-labelledby={HEADING_ID}>
          {stages.map((stage) => <StageRow key={stage.key} stage={stage} checklist={data} access={access} />)}
        </Panel>
      )}
    </Region>
  );
}
