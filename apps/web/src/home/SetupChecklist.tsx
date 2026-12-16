import { familyPart } from "../framework-packs/frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useRouterState } from "@tanstack/react-router";
import { useCallback, useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { ProfilePromptRow } from "../program-profile/ProfilePromptRow";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ActionLink, DividerRow, DividerRows, HomeCard, InlineFacts, InlineRow, ItemLines, RowWithAction, TightStack } from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { SetupStageText, type SetupStageState } from "../ui/status/SetupStageText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { WorkspaceView } from "../workspace-session/types";
import { LoadedAt, useHomeRead } from "./homeReads";
import {
  rememberedComplete,
  rememberComplete,
  setupChecklistQuery,
  type SetupChecklist as Checklist,
  type SetupCount,
  type SetupStage,
  type SetupStep,
  type StageKey,
  type StepKey,
} from "./setupChecklist";

/** The open stages the card lists before `Show all`: the next one only. */
const PREVIEW_SIZE = 1;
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
 * count. A step with nothing to count is still to do, so it never reads as if nothing were required. A step the
 * product cannot do yet has no words: the server lists it as not available, and the checklist neither counts nor shows it.
 */
const stepWords: Partial<Record<StepKey, { one: string; several: string; none: string; noneMapped?: string }>> = {
  frameworks_active: { one: "framework active", several: "frameworks active", none: "No framework to activate" },
  scope_recorded: {
    one: "scope kind recorded",
    several: "scope kinds recorded",
    none: "No scope kind",
  },
  applicability_recorded: {
    one: "control in the applicability statement",
    several: "controls in the applicability statement",
    none: "No control in a statement yet",
  },
  requirements_mapped: { one: "requirement has a control", several: "requirements have a control", none: "No requirement to map yet" },
  responsibilities_assigned: {
    one: "responsibility has a holder",
    several: "responsibilities have a holder",
    none: "No responsibility yet",
  },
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
  connectors_working: { one: "connector working", several: "connectors working", none: "No connector set up yet" },
  vendors_tiered: { one: "vendor tiered", several: "vendors tiered", none: "No vendor listed yet" },
  risks_assessed: { one: "risk assessed and treated", several: "risks assessed and treated", none: "No risk recorded yet" },
  auditor_invited: { one: "engagement has an auditor", several: "engagements have an auditor", none: "No engagement yet" },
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
  const single = singlePack(open);
  return { label: "Map controls", view: "frameworks", href: single ? packHref(single) : workspaceHref("frameworks") };
}

/**
 * The one open framework's pack page, when one framework is open and it is one pack. A framework shipped in parts
 * (SOC 2) has no single page: its row on Frameworks holds its categories.
 */
function singlePack(open: SetupCount[]) {
  const single = open.length === 1 ? open[0]?.framework : undefined;
  return single && !familyPart(single) ? single : undefined;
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
  const single = singlePack(open);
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
    case "responsibilities_assigned":
      return { label: "Name who is accountable", view: "responsibilities", href: workspaceHref("responsibilities") };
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

type StepWords = NonNullable<(typeof stepWords)[StepKey]>;

/** The step's words, or nothing for a step the product cannot do yet: it is neither counted nor shown. */
function wordsOf(step: SetupStep): StepWords | undefined {
  return step.state === "not_available" ? undefined : stepWords[step.key];
}

function countText(words: StepWords, count: SetupCount, checklist: Checklist) {
  if (count.total === 0) {
    if (words.noneMapped && hasMappedControls(checklist, count.framework)) return words.noneMapped;
    return words.none;
  }
  return `${count.done} of ${count.total} ${count.total === 1 ? words.one : words.several}`;
}

/**
 * Which framework is active, said as a fact, with how many more could be. The requirements step counts each active
 * framework by name, so a single active framework is named; with several, the number stands for them.
 */
function frameworksActiveFact(count: SetupCount, checklist: Checklist) {
  const more = count.total - count.done;
  if (count.done === 0) return more > 0 ? `No framework active, ${more} available` : "No framework active";
  const names = findStep(checklist, "requirements_mapped")?.counts.flatMap((entry) => entry.framework?.name ?? []) ?? [];
  const [only] = names;
  const active = count.done === 1 && names.length === 1 && only
    ? `${only} active`
    : `${count.done} ${count.done === 1 ? "framework" : "frameworks"} active`;
  return more > 0 ? `${active}, ${more} more available` : active;
}

/**
 * One fact per step so every stage reads in three layers at most whatever the number of active frameworks.
 * When several frameworks are active, a framework step summarizes how many frameworks are complete; the
 * per-framework detail stays on the page the stage opens. A step the product cannot do yet gives no fact.
 */
function stepFacts(step: SetupStep, checklist: Checklist): string[] {
  const words = wordsOf(step);
  if (!words) return [];
  const [only] = step.counts;
  if (step.key === "frameworks_active" && step.counts.length === 1 && only) return [frameworksActiveFact(only, checklist)];
  if (step.counts.length === 0) return ["Waits for an active framework"];
  if (step.counts.length === 1 && only) return [countText(words, only, checklist)];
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

/** A stage with nothing the product can do yet is left out of the list and the count. */
function hasAvailableStep(stage: SetupStage) {
  return stage.steps.some((step) => step.state !== "not_available");
}

function stageState(stage: SetupStage): SetupStageState {
  const available = stage.steps.filter((step) => step.state !== "not_available");
  if (available.every((step) => step.state === "done")) return "done";
  const started = available.some((step) => step.state === "done" || step.counts.some((count) => count.done > 0));
  return started ? "in_progress" : "not_started";
}

function StageRow({ stage, checklist, access, expanded }: { expanded: boolean; stage: SetupStage; checklist: Checklist; access: WorkspaceAccess }) {
  const open = stage.steps.find(isOpen);
  const action = open && actionOf(open, checklist);
  const title = stageTitles[stage.key];
  const headingId = `setup-stage-${stage.key}`;
  const summary = (
    <ItemLines
      lead={(
        <InlineRow>
          <Text as="span" type="label" id={headingId}>{title}</Text>
          <SetupStageText state={stageState(stage)} />
        </InlineRow>
      )}
      supporting={expanded && (
        <InlineFacts
          items={stage.steps.flatMap((step) => stepFacts(step, checklist)).map((fact, index) => (
            <Text key={index} type="supporting" color="secondary" hasTabularNumbers>{fact}</Text>
          ))}
        />
      )}
    />
  );
  const act = action && (lacksViewCapability(access, action.view)
    ? <Text type="supporting" color="secondary">{action.otherRole ?? "An operator with access to it does this."}</Text>
    : <ActionLink href={action.href} label={action.label} />);
  return <RowWithAction summary={summary} action={act} />;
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
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const expanded = useRouterState({ select: (state) => state.location.hash === "setup-stages" });
  // A workspace that completed its checklist when Home last read it does not show a loading checklist first.
  if (withdrawn || data?.complete || (!data && !failed && rememberedComplete(access))) return null;
  const stages = data?.stages.filter(hasAvailableStep) ?? [];
  const isStageDone = (stage: SetupStage) => stage.steps.every((step) => step.state !== "to_do");
  const openStages = stages.filter((stage) => !isStageDone(stage));
  const doneStages = stages.filter(isStageDone);
  const visibleStages = expanded ? stages : openStages.slice(0, PREVIEW_SIZE);
  const stageRows = (checklist: Checklist) => (
    <DividerRows as="ol" aria-labelledby={HEADING_ID}>
      {visibleStages.map((stage) => (
        <DividerRow key={stage.key} aria-labelledby={`setup-stage-${stage.key}`}>
          <StageRow stage={stage} checklist={checklist} access={access} expanded={expanded} />
        </DividerRow>
      ))}
    </DividerRows>
  );
  return (
    <HomeCard
      title="Setup checklist"
      headingId={HEADING_ID}
      meta={data && failed && loadedAt ? <LoadedAt value={loadedAt} /> : undefined}
      footer={stages.length > 0 && (
        <Button
          variant="secondary"
          label={expanded ? "Show fewer details" : `Show all ${stages.length} ${stages.length === 1 ? "stage" : "stages"}`}
          aria-expanded={expanded}
          onClick={() => onNavigateSearch(search, { hash: expanded ? HEADING_ID : "setup-stages" })}
        />
      )}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">Not available</Text>
        ) : (
          <DividerRowsSkeleton as="ol" label="Loading the setup checklist" rows={expanded ? 9 : PREVIEW_SIZE} />
        )
      ) : (
        <>
          <ProgressBar
            label="Setup progress"
            value={doneStages.length}
            max={Math.max(stages.length, 1)}
            hasValueLabel
            formatValueLabel={() => `${doneStages.length} of ${stages.length} stages done`}
          />
          <ProfilePromptRow access={access} />
          {visibleStages.length > 0 && (
            <TightStack>
              {!expanded && <Text type="supporting" weight="medium" color="secondary">Next step</Text>}
              {stageRows(data)}
            </TightStack>
          )}
        </>
      )}
    </HomeCard>
  );
}
