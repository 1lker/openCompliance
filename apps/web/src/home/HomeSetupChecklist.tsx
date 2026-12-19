import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { familyPart } from "../framework-packs/frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useRouterState } from "@tanstack/react-router";
import { useCallback, useEffect, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { firstOpenStep, programProfileQuery } from "../program-profile/transport";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ActionLink, DividerRow, DividerRows, HomeSetupCard, InlineRow, ItemLines, RowSection, RowSections } from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Icon } from "@astryxdesign/core/Icon";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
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

const t = i18n.getFixedT(null, "shell-home");

/** Phase order is independent of the API stages. Reviews follow evidence, separate from assigning owners. */
const phases = [
  { title: "setup.getSetUp", keys: ["frameworks_active", "scope_recorded", "applicability_recorded", "requirements_mapped",
    "responsibilities_assigned", "owners_assigned", "connectors_working"] },
  { title: "setup.bringTeam", keys: ["policies_in_force", "policies_acknowledged", "training_completed"] },
  { title: "setup.closeGaps", keys: ["evidence_collected", "reviews_scheduled", "vendors_tiered", "risks_assessed", "risks_approved"] },
  { title: "setup.prepareAudit", keys: ["auditor_invited", "auditor_request_list_ready"] },
] as const satisfies readonly { title: string; keys: readonly StepKey[] }[];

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
  return {
    label: t("setup.collectEvidence"),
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
    case "auditor_invited":
      return counts(step)
        ? { label: t("setup.inviteAnAuditor"), view: "engagements", href: workspaceHref("engagements") }
        : { label: t("setup.createAnEngagement"), view: "engagements", href: workspaceHref("engagements") };
    default:
      return frameworksAction();
  }
}

/** A step the product cannot do yet is neither counted nor shown. */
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
 * per-framework detail stays on the page the stage opens. A step the product cannot do yet gives no fact.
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

function isOpen(step: SetupStep) {
  return step.state === "to_do";
}

/** A stage with nothing the product can do yet is left out of the list and the count. */
function hasAvailableStep(stage: SetupStage) {
  return stage.steps.some((step) => step.state !== "not_available");
}

function roadmap(stages: SetupStage[]) {
  const entries = stages.flatMap((stage) => stage.steps
    .filter((step) => step.state !== "not_available")
    .map((step) => ({ key: stage.key, step })));
  return phases.map(({ title, keys }) => {
    const rows = keys.flatMap((key) => entries.filter(({ step }) => step.key === key));
    const groups = new Map<StageKey, SetupStep[]>();
    for (const { key, step } of rows) {
      const group = groups.get(key) ?? [];
      group.push(step);
      groups.set(key, group);
    }
    return { title, rows, groups };
  });
}

function RoadmapStep({ title, done, children }: { title: string; done: boolean; children: ReactNode }) {
  return (
    <InlineRow wrap="nowrap" fill="end" vAlign="start">
      <Icon icon={done ? "check" : "oc:notRun"} size="sm" color={done ? "success" : "secondary"} />
      <ItemLines lead={(
        <Text type="label">
          {done && <VisuallyHidden>{t("home.done")}</VisuallyHidden>}
          {title}
        </Text>
      )}>
        {children}
      </ItemLines>
    </InlineRow>
  );
}

function stepDetail(step: SetupStep, checklist: Checklist) {
  return <Text type="supporting" color="secondary" hasTabularNumbers>{stepFacts(step, checklist)}</Text>;
}

function stepAction(step: SetupStep, checklist: Checklist, access: WorkspaceAccess) {
  if (!isOpen(step)) return null;
  const action = actionOf(step, checklist);
  return lacksViewCapability(access, action.view)
    ? <Text type="supporting" color="secondary">{action.otherRole ?? t("setup.anOperatorWithAccessToIt")}</Text>
    : <ActionLink isFlush href={action.href} label={action.label} />;
}

/** Profile belongs to the first phase, but is independent of the nine stages counted by the server. */
function SetupRoadmap({ available, checklist, access }: {
  available: ReturnType<typeof roadmap>;
  checklist: Checklist;
  access: WorkspaceAccess;
}) {
  const canOpen = !lacksViewCapability(access, "program-profile");
  const profile = useQuery({ ...programProfileQuery(access), enabled: canOpen });
  const profileDone = profile.isSuccess && !firstOpenStep(profile.data);
  return (
    <RowSections>
      {available.map(({ title, rows, groups }) => {
        const withProfile = title === "setup.getSetUp" && canOpen && profile.isSuccess;
        const total = rows.length + Number(withProfile);
        if (!total) return null;
        const done = rows.filter(({ step }) => !isOpen(step)).length + Number(withProfile && profileDone);
        return (
          <RowSection
            key={title}
            label={t(title)}
            meta={(
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {t("setup.stepsDone", { done: formatCount(done), total: formatCount(total) })}
              </Text>
            )}
          >
            <DividerRows as="ol" aria-label={t(title)}>
              {withProfile && (
                <DividerRow aria-label={t("nav.companyProfile")}>
                  <RoadmapStep title={t("nav.companyProfile")} done={profileDone}>
                    {!profileDone && (
                      <ActionLink isFlush href={workspaceHref("program-profile")}
                        label={profile.data ? t("home.continueProfile") : t("home.startProfile")} />
                    )}
                  </RoadmapStep>
                </DividerRow>
              )}
              {Array.from(groups, ([key, steps]) => (
                <DividerRow key={key} aria-label={stageTitles[key]}>
                  <RoadmapStep title={stageTitles[key]} done={!steps.some(isOpen)}>
                    {steps.map((step) => (
                      <ItemLines key={step.key} supporting={stepDetail(step, checklist)}>
                        {stepAction(step, checklist, access)}
                      </ItemLines>
                    ))}
                  </RoadmapStep>
                </DividerRow>
              ))}
            </DividerRows>
          </RowSection>
        );
      })}
    </RowSections>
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

/** Show just the next required step on Home. The setup-stages fragment opens the full roadmap. */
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
  const doneStages = stages.filter(isStageDone);
  const available = roadmap(stages);
  const next = available.flatMap(({ rows }) => rows).find(({ step }) => isOpen(step));
  return (
    <HomeSetupCard
      title={t("setup.setupChecklist")}
      headingId={HEADING_ID}
      meta={data && failed && loadedAt ? <LoadedAt value={loadedAt} /> : undefined}
      footer={next && (
        <Button
          variant="secondary"
          label={t("setup.showAllSteps")}
          aria-haspopup="dialog"
          aria-expanded={expanded}
          onClick={() => onNavigateSearch(search, { hash: "setup-stages" })}
        />
      )}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">{t("setup.notAvailable")}</Text>
        ) : (
          <DividerRowsSkeleton as="ol" label={t("setup.loadingTheSetupChecklist")} rows={phases.length} />
        )
      ) : (
        <>
          <ProgressBar
            label={t("setup.done", { done: formatCount(doneStages.length), total: formatCount(stages.length) })}
            value={doneStages.length}
            max={Math.max(stages.length, 1)}
          />
          {next && (
            <>
              <ItemLines
                lead={(
                  <InlineRow>
                    <Text type="supporting" weight="medium" color="secondary">{t("setup.nextStep")}</Text>
                    <Text type="label">{stageTitles[next.key]}</Text>
                  </InlineRow>
                )}
                supporting={stepDetail(next.step, data)}
              />
              {stepAction(next.step, data, access)}
            </>
          )}
          <InfoDrawer title={t("setup.setupChecklist")} isOpen={expanded}
            onClose={() => onNavigateSearch(search, { hash: HEADING_ID })}>
            <SetupRoadmap available={available} checklist={data} access={access} />
          </InfoDrawer>
        </>
      )}
    </HomeSetupCard>
  );
}
