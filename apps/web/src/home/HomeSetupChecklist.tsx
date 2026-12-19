import { connectorPeekHref } from "../connector-coverage/display";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { connectorText } from "../connectors/connectorText";
import { connectionReason } from "../connectors/connectionState";
import { Mark } from "../ui/marks/Mark";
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
import { ProfilePromptRow } from "../program-profile/ProfilePromptRow";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ActionLink, DividerRow, DividerRows, FoldedRows, HomeCard, InlineFacts, InlineRow, ItemLines, ListRow, Rows, RowWithAction, TightStack } from "../ui/layout";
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

const t = i18n.getFixedT(null, "shell-home");

/** The open stages the card lists before `Show all`: the next one only. */
const PREVIEW_SIZE = 1;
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
 * One fact per step so every stage reads in three layers at most whatever the number of active frameworks.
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

function stageState(stage: SetupStage): SetupStageState {
  const available = stage.steps.filter((step) => step.state !== "not_available");
  if (available.every((step) => step.state === "done")) return "done";
  const started = available.some((step) => step.state === "done" || step.counts.some((count) => count.done > 0));
  return started ? "in_progress" : "not_started";
}

function connectorReason(connector: Checklist["connectors"][number]) {
  if (connector.reason) return connectionReason(connector.reason, connector.state === "failing" ? "failing" : "degraded");
  if (connector.state === "failing") return connectorText("connectors.accessRefusedOrUnreachable");
  return connector.state === "never_run" ? connectorText("connectors.noRunYet") : connectorText("connectors.rateLimitedOrPartlyRead");
}

/** Keep a large workspace from pushing the remaining stages out of reach. */
const CONNECTOR_PREVIEW = 6;

function issuePriority(item: Checklist["connectors"][number]) {
  if (item.state === "failing" || item.state === "degraded") return 0;
  return item.reason ? 1 : 2;
}

function ConnectorIssues({ checklist, access }: { checklist: Checklist; access: WorkspaceAccess }) {
  const issues = checklist.connectors
    .filter((item) => item.state !== "healthy" || item.reason === "setting_not_set")
    .sort((a, b) => issuePriority(a) - issuePriority(b));
  if (!issues.length) return null;
  const rows = (items: typeof issues) => (
    <Rows kind="links" aria-label={t("setup.checkConnectors")}>
      {items.map((item) => {
        const { provider } = item;
        const { label, setup } = providerDisplay[provider];
        const href = setup.href && canOpenProviderSetup(access, provider) ? setup.href : connectorPeekHref(provider);
        return (
          <ListRow key={provider} href={href} title={(
            <InlineRow as="span">
              <Mark kind="connector" id={provider}>{label}</Mark>
              <Text type="supporting" color="secondary">{connectorReason(item)}</Text>
            </InlineRow>
          )} />
        );
      })}
    </Rows>
  );
  const more = issues.slice(CONNECTOR_PREVIEW);
  return (
    <>
      {rows(issues.slice(0, CONNECTOR_PREVIEW))}
      {more.length > 0 && (
        <FoldedRows label={t("moreTabs", { value: formatCount(more.length) })}>
          {rows(more)}
        </FoldedRows>
      )}
    </>
  );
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
    ? <Text type="supporting" color="secondary">{action.otherRole ?? t("setup.anOperatorWithAccessToIt")}</Text>
    : <ActionLink href={action.href} label={action.label} />);
  const row = <RowWithAction summary={summary} action={act} />;
  if (stage.key !== "systems") return row;
  return (
    <TightStack>
      {row}
      <ConnectorIssues checklist={checklist} access={access} />
    </TightStack>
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
      title={t("setup.setupChecklist")}
      headingId={HEADING_ID}
      meta={data && failed && loadedAt ? <LoadedAt value={loadedAt} /> : undefined}
      footer={stages.length > 0 && (
        <Button
          variant="secondary"
          label={expanded ? t("setup.showFewerDetails") : t("setup.show", { count: stages.length, value: formatCount(stages.length) })}
          aria-expanded={expanded}
          onClick={() => onNavigateSearch(search, { hash: expanded ? HEADING_ID : "setup-stages" })}
        />
      )}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">{t("setup.notAvailable")}</Text>
        ) : (
          <DividerRowsSkeleton as="ol" label={t("setup.loadingTheSetupChecklist")} rows={expanded ? 9 : PREVIEW_SIZE} />
        )
      ) : (
        <>
          <ProgressBar
            label={t("setup.setupProgress")}
            value={doneStages.length}
            max={Math.max(stages.length, 1)}
            hasValueLabel
            formatValueLabel={() => t("setup.done", { done: formatCount(doneStages.length), total: formatCount(stages.length) })}
          />
          <ProfilePromptRow access={access} />
          {visibleStages.length > 0 && (
            <TightStack>
              {!expanded && <Text type="supporting" weight="medium" color="secondary">{t("setup.nextStep")}</Text>}
              {stageRows(data)}
            </TightStack>
          )}
        </>
      )}
    </HomeCard>
  );
}
