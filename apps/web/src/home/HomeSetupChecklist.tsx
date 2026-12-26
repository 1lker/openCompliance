import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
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
import { firstOpenStep, programProfileQuery } from "../program-profile/transport";
import { peopleHref } from "../people-register/route";
import { workKindLabel } from "../my-work/WorkTable";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ActionLink, HomeCard, HomeGroup, HomeLeadAction, InlineFacts, ListRow, RowGoEnd, Rows, StepGroup } from "../ui/layout";
import { useIsNarrow } from "../ui/breakpoints";
import { WorkGlyph } from "../ui/MyWorkLayout";
import { SetupGroupHeading } from "../ui/Setup";
import { PageFailure } from "../ui/states/PageFailure";
import { HomeSetupSkeleton } from "../ui/states/PageSkeleton";
import { SetupStageText, SetupStepMark, type SetupStageState } from "../ui/status/SetupStageText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { WorkspaceView } from "../workspace-session/types";
import { LoadedAt, useHomeRead } from "./homeReads";
import { isRoadmapStep, openPhase, phaseSteps, SETUP_PHASES, setupOrder } from "./setupPhases";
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

const t = i18n.getFixedT(null, "shell-home");

const HEADING_ID = "home-setup-heading";

const stageTitles: Record<StageKey, string> = {
  get frameworks_and_scope() { return t("setup.frameworksAndScope"); },
  get controls_and_owners() { return t("setup.controlsAndOwners"); },
  get policies() { return t("nav.policies"); },
  get evidence() { return t("nav.evidence"); },
  get people() { return t("nav.people"); },
  get systems() { return t("setup.systems"); },
  get vendors() { return t("nav.vendors"); },
  get risks() { return t("nav.risks"); },
  get audit() { return t("setup.audit"); },
};

/** The steps a framework judges: with none active they wait for one. */
const frameworkSteps: ReadonlySet<StepKey> = new Set<StepKey>(["requirements_mapped", "policies_in_force", "evidence_collected"]);

/**
 * When more than one framework is active, a framework step summarizes how many frameworks are complete rather than
 * listing each framework in the stage row; the per-framework detail stays on the page the stage opens.
 */
const multiFrameworkWords: Partial<Record<StepKey, string>> = {
  get requirements_mapped() { return t("setup.frameworksWithAllRequirementsMapped"); },
  get policies_in_force() { return t("setup.frameworksWithAllPoliciesInForce"); },
  get evidence_collected() { return t("setup.frameworksWithAllRequiredEvidenceCollected"); },
};

/** One action: the page where the work is done, and who does it for a member whose capabilities do not reach it. */
type Action = { label: string; view: WorkspaceView; href: string; otherRole?: string };

function frameworksAction(): Action {
  return { label: t("setup.activateAFramework"), view: "frameworks", href: workspaceHref("frameworks") };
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
    return { label: t("setup.addStarterControls"), view: "controls", href: workspaceHref("controls", { starter: "frameworks" }) };
  }
  const single = singlePack(open);
  return { label: t("setup.mapControls"), view: "frameworks", href: single ? packHref(single) : workspaceHref("frameworks") };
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
    if (step.key === "policies_in_force") return { label: t("setup.linkAPolicy"), view: "policies", href: workspaceHref("policies") };
    return { label: t("setup.addEvidenceItems"), view: "controls", href: workspaceHref("controls") };
  }
  if (step.key === "policies_in_force") return { label: t("setup.publishPolicies"), view: "policies", href: workspaceHref("policies") };
  const single = singlePack(open);
  // Several frameworks share their controls: the ones a required document is missing from stand together in the register.
  return single
    ? { label: t("setup.collectEvidence"), view: "frameworks", href: packHref(single, undefined, "documents") }
    : { label: t("setup.collectEvidence"), view: "controls", href: workspaceHref("controls", { health: "needs_attention" }) };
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
      return { label: t("setup.recordProgramScope"), view: "program-scope", href: workspaceHref("program-scope") };
    case "applicability_recorded":
      return { label: t("setup.recordApplicability"), view: "applicability-statements", href: workspaceHref("applicability-statements") };
    case "responsibilities_assigned":
      return { label: t("setup.nameWhoIsAccountable"), view: "responsibilities", href: workspaceHref("responsibilities") };
    case "owners_assigned":
      return { label: t("setup.assignOwners"), view: "controls", href: workspaceHref("controls") };
    case "reviews_scheduled":
      return { label: t("setup.scheduleReviews"), view: "controls", href: workspaceHref("controls") };
    case "policies_acknowledged":
      return counts(step)
        ? { label: t("setup.reviewAcknowledgements"), view: "policies", href: workspaceHref("policies") }
        : { label: t("setup.assignPolicies"), view: "policies", href: workspaceHref("policies") };
    case "connectors_working":
      return counts(step)
        ? { label: t("setup.checkConnectors"), view: "connectors", href: workspaceHref("connectors"), otherRole: t("setup.anAdministratorChecksConnectors") }
        : { label: t("setup.connectASource"), view: "connectors", href: workspaceHref("connectors"), otherRole: t("setup.anAdministratorConnectsSources") };
    case "vendors_tiered":
      return counts(step)
        ? { label: t("setup.tierVendors"), view: "vendors", href: workspaceHref("vendors") }
        : { label: t("setup.addVendors"), view: "vendors", href: workspaceHref("vendors") };
    case "risks_assessed":
      return { label: t("setup.assessRisks"), view: "risk-register", href: workspaceHref("risk-register") };
    case "training_completed":
      return { label: t("setup.reviewTrainings"), view: "people", href: peopleHref({ tab: "trainings" }) };
    case "risks_approved":
      return { label: t("setup.reviewAcceptedRisks"), view: "risk-register", href: workspaceHref("risk-register", { treatment: "accept" }) };
    case "auditor_invited":
      return counts(step)
        ? { label: t("setup.inviteAnAuditor"), view: "engagements", href: workspaceHref("engagements") }
        : { label: t("setup.createAnEngagement"), view: "engagements", href: workspaceHref("engagements") };
    default:
      return frameworksAction();
  }
}

/** A step that asks nothing of this workspace is neither counted nor shown. */
function wordsOf(step: SetupStep) {
  if (step.state === "not_available" || !i18n.exists(`shell-home:none.${step.key}`)) return;
  return {
    key: step.key,
    none: t(`none.${step.key}`),
    noneMapped: step.key === "policies_in_force" || step.key === "evidence_collected"
      ? t(`noneMapped.${step.key}`) : undefined,
  };
}

type StepWords = NonNullable<ReturnType<typeof wordsOf>>;

function progress(key: StepKey, done: number, total: number) {
  return t(`progress.${key}`, { count: total, done: formatCount(done), total: formatCount(total) });
}

function countText(words: StepWords, count: SetupCount, checklist: Checklist) {
  if (count.total === 0) {
    if (words.noneMapped && hasMappedControls(checklist, count.framework)) return words.noneMapped;
    return words.none;
  }
  return progress(words.key, count.done, count.total);
}

/**
 * Which framework is active, said as a fact, with how many more could be. The requirements step counts each active
 * framework by name, so a single active framework is named; with several, the number stands for them.
 */
function frameworksActiveFact(count: SetupCount, checklist: Checklist) {
  const more = count.total - count.done;
  if (count.done === 0) return more > 0 ? t("setup.available", { more: formatCount(more) }) : t("setup.noFrameworkActive");
  const names = findStep(checklist, "requirements_mapped")?.counts.flatMap((entry) => entry.framework?.name ?? []) ?? [];
  const [only] = names;
  const active = count.done === 1 && names.length === 1 && only
    ? t("setup.single", { only })
    : t("setup.active", { count: count.done, value: formatCount(count.done) });
  return more > 0 ? t("setup.more", { active, more: formatCount(more) }) : active;
}

/**
 * Each roadmap step keeps one fact regardless of the number of active frameworks.
 * When several frameworks are active, a framework step summarizes how many frameworks are complete; the
 * per-framework detail stays on the page the stage opens. A step that asks nothing of this workspace gives no fact.
 */
function stepFacts(step: SetupStep, checklist: Checklist): string[] {
  const words = wordsOf(step);
  if (!words) return [];
  const [only] = step.counts;
  if (step.key === "frameworks_active" && step.counts.length === 1 && only) return [frameworksActiveFact(only, checklist)];
  if (step.counts.length === 0) return [t("setup.waitsForAnActiveFramework")];
  if (step.counts.length === 1 && only) return [countText(words, only, checklist)];
  const summaryNoun = multiFrameworkWords[step.key];
  const summary = (done: number) => summaryNoun
    ? t("setup.multi", { done: formatCount(done), total: formatCount(step.counts.length), summaryNoun })
    : progress(words.key, done, step.counts.length);
  if (step.counts.every((count) => count.total === 0)) {
    if (words.noneMapped && step.counts.every((count) => hasMappedControls(checklist, count.framework))) {
      return [words.noneMapped];
    }
    if (!step.counts.some((count) => hasMappedControls(checklist, count.framework))) {
      return [words.none];
    }
    return [summary(0)];
  }
  const done = step.counts.filter(isCountDone).length;
  return [summary(done)];
}

type RoadmapStep = {
  key: StepKey | "company_profile";
  state: SetupStageState;
  fact: string;
  action?: Action;
  /** A framework step before any framework is active: its action is the one of the step before it. */
  waits?: boolean;
  /** The evidence step while documents are asked for and none is collected. */
  isFirstEvidence?: boolean;
  /** What Home's lead row says in place of `fact`: with several frameworks, that no evidence is collected in any of them. */
  leadFact?: string;
};

function stepOf(step: SetupStep, checklist: Checklist): RoadmapStep {
  const isFirstEvidence = awaitsFirstEvidence(step);
  const started = step.counts.some((count) => count.done > 0);
  return {
    key: step.key,
    state: step.state === "done" ? "done" : started ? "in_progress" : "not_started",
    fact: stepFacts(step, checklist).join(" "),
    action: step.state === "to_do" ? actionOf(step, checklist) : undefined,
    waits: frameworkSteps.has(step.key) && step.counts.length === 0,
    isFirstEvidence,
    leadFact: isFirstEvidence && step.counts.length > 1 ? t("setup.noRequiredEvidence") : undefined,
  };
}

function StepRow({ step, access, compact }: { step: RoadmapStep; access: WorkspaceAccess; compact?: boolean }) {
  const title = t(`setup.step.${step.key}`);
  const { action } = step;
  const restricted = action && lacksViewCapability(access, action.view);
  const actionable = Boolean(action && !restricted);
  if (compact && action && !restricted) {
    return (
      <ListRow
        leading={<SetupStepMark state={step.state} />}
        href={action.href}
        title={step.waits ? title : action.label}
        meta={step.key === "company_profile" ? <>{title} · {step.fact}</> : step.fact}
        status={<RowGoEnd />}
      />
    );
  }
  return (
    <ListRow
      aria-label={title}
      leading={<SetupStepMark state={step.state} />}
      title={title}
      meta={step.fact}
      hasBodyLink={actionable}
      status={actionable && <RowGoEnd />}
      body={action && (restricted
        ? <Text type="supporting" color="secondary">{action.otherRole ?? t("setup.anOperatorWithAccessToIt")}</Text>
        : <ActionLink isFlush tone="accent" href={action.href} label={action.label} />)}
    />
  );
}

function stageState(stage: SetupStage): SetupStageState {
  const available = stage.steps.filter((step) => step.state !== "not_available");
  if (available.every((step) => step.state === "done")) return "done";
  const started = available.some((step) => step.state === "done" || step.counts.some((count) => count.done > 0));
  return started ? "in_progress" : "not_started";
}

type StageGroup = { stage: SetupStage; rows: RoadmapStep[] };

/** Whether active frameworks ask for evidence documents and none is collected yet: the control list is in, the proof is not. */
function awaitsFirstEvidence(step: SetupStep) {
  return step.key === "evidence_collected" && step.counts.some((count) => count.total > 0) && step.counts.every((count) => count.done === 0);
}

/**
 * The order in which steps come next. Once some requirements have a control, the last few give way to the scope and the
 * applicability statement. The first evidence comes as soon as the controls that ask for it are in; once some is
 * collected, the step waits in its own place again.
 */
function leadOrder({ key, state, isFirstEvidence }: RoadmapStep): number {
  if (key === "company_profile") return -1;
  if (isFirstEvidence) return setupOrder("requirements_mapped") + 0.5;
  return key === "requirements_mapped" && state === "in_progress" ? setupOrder("applicability_recorded") + 0.5 : setupOrder(key);
}

/** Each stage owns one chip. Its review step belongs to Close gaps in the phase view. */
function ChecklistRows({ groups, profile, access, byStage }: {
  groups: StageGroup[];
  profile?: RoadmapStep;
  access: WorkspaceAccess;
  byStage: boolean;
}) {
  const next = [...(profile ? [profile] : []), ...groups.flatMap(({ rows }) => rows)].filter((row) => row.action).sort((a, b) => leadOrder(a) - leadOrder(b))[0];
  const profileRow = profile && (
    <StepGroup title={t("nav.companyProfile")} hint={next === profile ? t("setup.nextStep") : undefined}>
      <StepRow step={profile} access={access} />
    </StepGroup>
  );
  if (byStage) {
    return (
      <>
        {profileRow}
        {groups.map(({ stage, rows }) => (
          <StepGroup
            key={stage.key}
            title={stageTitles[stage.key]}
            hint={next && rows.includes(next) ? t("setup.nextStep") : undefined}
            status={<SetupStageText state={stageState(stage)} />}
          >
            {rows.map((row) => <StepRow key={row.key} step={row} access={access} />)}
          </StepGroup>
        ))}
      </>
    );
  }

  const steps = new Map(groups.flatMap((group) => group.rows.map((row) => [row.key, row] as const)));
  const current = openPhase((key) => Boolean(steps.get(key)?.action), Boolean(profile?.action));
  // One phase at a time: its open steps under the progress bar. The stage view lists every stage and step.
  const currentRows = current && [
    ...(current === "getSetUp" && profile ? [profile] : []),
    ...phaseSteps(current).flatMap((key) => steps.get(key) ?? []),
  ].filter((row) => row.state !== "done");
  if (currentRows?.length) {
    return (
      <Rows kind="steps" aria-label={t(`setup.${current}`)}>
        {currentRows.map((row) => <StepRow key={row.key} step={row} access={access} compact />)}
      </Rows>
    );
  }
  // No step has an action left for this member: where each phase stands.
  return (
    <>
      {SETUP_PHASES.map((phase) => {
        const rows = phaseSteps(phase).flatMap((key) => steps.get(key) ?? []);
        if (phase === "getSetUp" && profile) rows.unshift(profile);
        if (!rows.length) return null;
        const done = rows.filter((row) => row.state === "done").length;
        return (
          <SetupGroupHeading
            key={phase}
            label={t(`setup.${phase}`)}
            state={done === rows.length ? "done" : done > 0 ? "in_progress" : "not_started"}
            count={`${formatCount(done)}/${formatCount(rows.length)}`}
          />
        );
      })}
    </>
  );
}

export function useProfileStep(access: WorkspaceAccess, enabled: boolean) {
  const canRead = enabled && !lacksViewCapability(access, "program-profile");
  const profile = useQuery({ ...programProfileQuery(access), enabled: canRead });
  if (!canRead || !profile.isSuccess) return { loading: canRead && profile.isPending };
  const done = !firstOpenStep(profile.data);
  const state = done ? "done" : profile.data ? "in_progress" : "not_started";
  const label = profile.data ? t("home.continueProfile") : t("home.startProfile");
  const step: RoadmapStep = {
    key: "company_profile",
    state,
    fact: done ? t("setup.profileSaved") : profile.data ? t("home.inProgress") : t("home.notStarted"),
    action: done ? undefined : { label, view: "program-profile", href: workspaceHref("program-profile") },
  };
  return { loading: false, step };
}

/**
 * The checklist's read. Only a refused session asks the workspace to check it again; an answer that is not a checklist
 * takes the checklist away and leaves the rest of Home alone. Initial failures and Retry stay together in the card.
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
  useHomeRead("checklist", { failed: failed && Boolean(checklist.data) && !complete, hasResult: Boolean(checklist.data), retry });
  return {
    data: checklist.data,
    retry,
    failed,
    withdrawn,
    loadedAt: checklist.dataUpdatedAt ? new Date(checklist.dataUpdatedAt).toISOString() : undefined,
  };
}

/**
 * The next setup step for Needs attention: the first open step in the checklist's order that this member can do, then
 * vendor tiers, which only the stage view lists. The company profile stays in the checklist, because the first sign-in
 * already offered it. The server says when setup may no longer lead (`leadsHome`), also with steps open. Without the
 * checklist there is no step, and its card says that it could not be read.
 */
export function useNextSetupStep(access: WorkspaceAccess, enabled: boolean): { loading: boolean; isUnread?: boolean; step?: RoadmapStep } {
  const { data, isPending } = useQuery({ ...setupChecklistQuery(access), enabled });
  if (!enabled) return { loading: false };
  if (!data) {
    const open = !rememberedComplete(access);
    return { loading: isPending && open, isUnread: !isPending && open };
  }
  if (data.complete || !data.leadsHome) return { loading: false };
  const steps = data.stages.flatMap((stage) => stage.steps).filter((step) => step.state === "to_do")
    .map((step) => stepOf(step, data))
    .sort((a, b) => leadOrder(a) - leadOrder(b));
  return { loading: false, step: steps.find(({ action }) => action && !lacksViewCapability(access, action.view)) };
}

/** The next setup step as Home's lead row. */
export function SetupLead({ step, headingId }: { step: RoadmapStep; headingId: string }) {
  const narrow = useIsNarrow();
  const { action } = step;
  if (!action) return null;
  const kind = workKindLabel("setup_step");
  const fact = step.leadFact ?? step.fact;
  const open = <HomeLeadAction label={i18n.t("workspace-admin:myWork.row.open")} title={action.label} href={action.href} />;
  return (
    <HomeGroup>
      <Rows aria-labelledby={headingId}>
        <ListRow
          leading={<WorkGlyph kind="setup_step" />}
          wrapMeta
          title={action.label}
          href={action.href}
          meta={<InlineFacts items={[kind, fact]} />}
          metaTitle={`${kind} · ${fact}`}
          status={!narrow && open}
          body={narrow ? open : undefined}
        />
      </Rows>
    </HomeGroup>
  );
}

/** Pattern 4 keeps setup in the rail. The stage view includes completed steps and their details. */
export default function SetupChecklist({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { data, failed, withdrawn, loadedAt, retry } = useSetupChecklist(access, onAccessChange);
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const byStage = useRouterState({ select: (state) => state.location.hash === "setup-stages" });
  const hidden = withdrawn || data?.complete || (!data && !failed && rememberedComplete(access));
  const profile = useProfileStep(access, !hidden);
  const loading = !failed && (!data || profile.loading);
  useEffect(() => {
    if (byStage && !hidden && !loading) document.getElementById(HEADING_ID)?.scrollIntoView();
  }, [byStage, hidden, loading]);
  if (hidden) return null;
  if (loading) return <HomeSetupSkeleton phases={SETUP_PHASES} />;

  const stages = data?.stages.filter((stage) => stage.steps.some((step) => step.state !== "not_available")) ?? [];
  const done = stages.filter((stage) => stageState(stage) === "done").length;
  const groups = data ? stages.flatMap((stage) => {
    const rows = stage.steps
      .filter((step) => step.state !== "not_available" && (byStage || isRoadmapStep(step.key)))
      .map((step) => stepOf(step, data));
    return rows.length ? [{ stage, rows }] : [];
  }) : [];
  // Every step counts in both views, so the total stays the same when the stages open.
  const steps = [
    ...(profile.step ? [profile.step] : []),
    ...stages.flatMap((stage) => stage.steps).filter((step) => step.state !== "not_available"),
  ];
  const completed = steps.filter((step) => step.state === "done").length;
  const stepCount = t("setup.totalSteps", {
    done: formatCount(completed),
    total: formatCount(steps.length),
  });
  return (
    <HomeCard
      title={t("setup.setupChecklist")}
      headingId={HEADING_ID}
      meta={data && (failed && loadedAt ? <LoadedAt value={loadedAt} /> : stepCount)}
      footer={stages.length > 0 && (
        <>
          {!byStage && done < stages.length && !groups.some((group) => group.rows.some((row) => row.action)) && (
            <Text type="supporting" color="secondary">{t("setup.nextStep")}</Text>
          )}
          <Button
            variant="secondary"
            label={byStage ? t("setup.showFewerDetails") : t("setup.show", { count: stages.length, value: formatCount(stages.length) })}
            aria-expanded={byStage}
            onClick={() => onNavigateSearch(search, { hash: byStage ? HEADING_ID : "setup-stages" })}
          />
        </>
      )}
    >
      {!data ? (
        <PageFailure
          kind="load"
          title={t("states.failed", { names: t("home.theSetupChecklist") })}
          description={t("setup.notAvailable")}
          onRetry={retry}
        />
      ) : (
        <>
          <ProgressBar
            label={t("setup.setupProgress")}
            value={byStage ? done : completed}
            max={Math.max(byStage ? stages.length : steps.length, 1)}
            isLabelHidden={!byStage}
            hasValueLabel={byStage}
            formatValueLabel={() => byStage ? t("setup.done", { done: formatCount(done), total: formatCount(stages.length) }) : stepCount}
          />
          <ChecklistRows groups={groups} profile={profile.step} access={access} byStage={byStage} />
        </>
      )}
    </HomeCard>
  );
}
