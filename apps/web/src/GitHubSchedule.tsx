import { Trans, useTranslation } from "react-i18next";
import { connectorCount } from "./connectors/connectorText";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "./api";
import type { components } from "./generated/schema";
import { CollectionCoverageText } from "./collection-coverage/CollectionCoverageText";
import { isCoverageLag, RUN_REASONS } from "./collection-coverage/coverageText";
import { decodeRollUp } from "./github-connection/repositories";
import GitHubWindow from "./GitHubWindow";
import { useHomeRead } from "./home/homeReads";
import ScheduleDrawer, { DEFAULT_INTERVAL_HOURS, isInterval } from "./github-schedule/ScheduleDrawer";
import { DateText } from "./ui/DateText";
import { useActionToast } from "./ui/feedback";
import { Actions, ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ItemLines, MachineText, PageFailure, Region, RowWithAction } from "./ui/layout";
import { ProofList, ProofRow } from "./ui/layout/ProofRows";
import type { ConnectorActions } from "./connector-screen/ConnectorActions";
import { focusAfterClosingModals, OverlayPresence } from "./ui/overlay/OverlayPresence";
import { CellPendingSkeleton, ConnectionSkeletonBody, PendingBox } from "./ui/states/PageSkeleton";
import ScheduleDialog, { intervalText } from "./connectors/ScheduleDialog";
import "./ui/icons";
import { evidenceHref } from "./WorkspaceOverview";
import { CHECK_RESULT_FORMS, CheckResultBadge } from "./ui/status/CheckResultBadge";
import { COVERAGE_FORMS, CoverageText, type Coverage } from "./ui/status/CoverageText";
import { RESULT_TONES } from "./ui/status/resultTones";
import { LifecycleText } from "./ui/status/LifecycleText";
import { reachesSection } from "./workspace-session/capabilities";
import { sameAccess } from "./shared/access";
import { isAuthError } from "./shared/apiError";
import { isRecord, isTimestamp } from "./shared/decoders";
import { REVALIDATE_INTERVAL_MS } from "./shared/queryTiming";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "./shared/timeouts";
import { TextLink } from "./ui/layout/TextLink";

const schedulePath = "/api/connectors/github/schedule";

type Schedule = components["schemas"]["ScheduleSettings"];
type Run = components["schemas"]["ScheduleRun"];
type Summary = components["schemas"]["ScheduleResponse"];
type Update = components["schemas"]["ScheduleRequest"];
type Action = "save" | "disable" | "older" | "latest";

function isSchedule(value: unknown): value is Schedule {
  return (
    isRecord(value) &&
    typeof value.enabled === "boolean" &&
    isInterval(value.intervalHours) &&
    (value.nextRunAt === null || isTimestamp(value.nextRunAt))
  );
}

function isRun(value: unknown): value is Run {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    isTimestamp(value.dueAt) &&
    isTimestamp(value.observedAt) &&
    isTimestamp(value.windowFrom) &&
    isTimestamp(value.windowUntil) &&
    typeof value.ruleVersion === "string" &&
    typeof value.complete === "boolean" &&
    (value.result === "passed" || value.result === "failed" || value.result === "insufficient_evidence") &&
    (value.reason == null || typeof value.reason === "string") &&
    Array.isArray(value.checkIds) &&
    value.checkIds.every((id) => typeof id === "string" && id.length > 0)
  );
}

export async function readSummary(signal: AbortSignal, before?: string, update?: Update): Promise<Summary> {
  const path = before ? `${schedulePath}?${new URLSearchParams({ before })}` : schedulePath;
  const response = await fetch(path, {
    signal,
    cache: "no-store",
    ...(update && {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(update),
    }),
  });
  if (!response.ok) throw new ApiError(response.status);
  const payload: unknown = await response.json();
  if (
    !isRecord(payload) ||
    typeof payload.configured !== "boolean" ||
    typeof payload.requiresScopeRefresh !== "boolean" ||
    typeof payload.workspaceId !== "string" ||
    typeof payload.memberId !== "string" ||
    (payload.schedule !== null && !isSchedule(payload.schedule)) ||
    (payload.coverage != null && !isCoverageLag(payload.coverage)) ||
    !Array.isArray(payload.runs) ||
    !payload.runs.every(isRun) ||
    (payload.nextBefore !== null && (typeof payload.nextBefore !== "string" || !payload.nextBefore))
  ) {
    throw new Error("Invalid GitHub schedule summary");
  }
  return {
    workspaceId: payload.workspaceId,
    memberId: payload.memberId,
    configured: payload.configured,
    requiresScopeRefresh: payload.requiresScopeRefresh,
    running: payload.running === true,
    schedule: payload.schedule,
    coverage: payload.coverage ?? null,
    repositories: decodeRollUp(payload.repositories),
    runs: payload.runs,
    nextBefore: payload.nextBefore,
  };
}

function sameScope(summary: Summary, workspaceId: string, memberId: string) {
  return summary.workspaceId === workspaceId && summary.memberId === memberId;
}

/** A complete run covered its window; an incomplete one that still recorded checks covered part of it. */
function runCoverage(run: Run): Coverage {
  if (run.complete) return "covered";
  return run.checkIds.length > 0 ? "partial" : "not_covered";
}

function RunRow({ run, onBackfill }: { run: Run; onBackfill?: () => void }) {
  const { t } = useTranslation("evidence-connectors");
  const explanation = run.reason ? RUN_REASONS.get(run.reason) : undefined;
  const detailItems = [
    explanation && <Text key="explanation" type="supporting" color="secondary">{explanation}</Text>,
    ...run.checkIds.map((id) => (
      <TextLink key={id} href={evidenceHref(id)}>
        {t("connectors.githubSchedule.checkLink", { id })}
      </TextLink>
    )),
  ];
  const summary = (
    <ItemLines
      lead={(
        <InlineRow>
          <Text weight="semibold">
            <Trans ns="evidence-connectors" i18nKey="connectors.githubSchedule.runDue" components={{ date: <DateText value={run.dueAt} withTime /> }} />
          </Text>
          <CheckResultBadge result={run.result} />
          <CoverageText coverage={runCoverage(run)} />
        </InlineRow>
      )}
      supporting={(
        <InlineFacts
          items={[
            <Fragment key="observed"><Trans ns="evidence-connectors" i18nKey="connectors.githubSchedule.runObserved" components={{ date: <DateText value={run.observedAt} withTime /> }} /></Fragment>,
            <Fragment key="window">
              <Trans ns="evidence-connectors" i18nKey="connectors.githubSchedule.window"
                components={{ from: <DateText value={run.windowFrom} withTime />, until: <DateText value={run.windowUntil} withTime /> }} />
            </Fragment>,
            <Fragment key="rule">{t("connectors.githubSchedule.ruleVersion", { version: run.ruleVersion })}</Fragment>,
          ]}
        />
      )}
    >
      {detailItems.some(Boolean) && <InlineFacts items={detailItems} />}
    </ItemLines>
  );
  return (
    <RowWithAction
      summary={summary}
      action={onBackfill ? (
        <Button
          label={t("connectors.githubSchedule.backfill")}
          variant="secondary"
          onClick={onBackfill}
        />
      ) : undefined}
    />
  );
}

/**
 * The GitHub schedule's read and its writes, shared by Home's region (roles without the GitHub page) and the GitHub page,
 * where the schedule is a fact with its actions beside it and the runs are their own region.
 */
export function useGitHubSchedule(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  /** A run that was under way has ended. */
  onRunEnded?: () => void,
) {
  const { t } = useTranslation("evidence-connectors");
  const { workspaceId, memberId } = access;
  // The session this schedule was opened with, presets included: a change of presets alone is a new session.
  const sessionRef = useRef(access);
  sessionRef.current = access;
  const changesSchedule = reachesSection(access, "changeGitHubSchedule");
  const [summary, setSummary] = useState<Summary>();
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState<Action>();
  const [initialError, setInitialError] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const [attempt, setAttempt] = useState(0);
  const [older, setOlder] = useState(false);
  const olderRef = useRef(older);
  const runEnded = useRef(onRunEnded);
  useLayoutEffect(() => {
    olderRef.current = older;
    runEnded.current = onRunEnded;
  });
  const [backfill, setBackfill] = useState<Run>();
  const pending = useRef(false);
  const requests = useRef(0);
  const scheduleOpener = useRef<HTMLButtonElement>(null);
  const wasEditing = useRef(false);
  const revalidation = useRef<object | null>(null);
  const retriedInitialAuth = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const enabled = summary?.schedule?.enabled === true;
  const scheduleDrawerOpen = Boolean(summary?.configured && editing);
  const canBackfill = summary?.configured === true && !summary.requiresScopeRefresh
    && reachesSection(access, "backfillGitHubWindow");
  const backfillSignal = lifetime.current?.signal;

  useLayoutEffect(() => {
    const hadDrawer = wasEditing.current;
    wasEditing.current = scheduleDrawerOpen;
    if (hadDrawer && !scheduleDrawerOpen) {
      return focusAfterClosingModals(() => scheduleOpener.current);
    }
  }, [scheduleDrawerOpen]);

  const revalidateAccess = useCallback(
    async (failure: ApiError, signal: AbortSignal, source: "initial" | "action"): Promise<boolean> => {
      if (signal.aborted || revalidation.current !== null) return true;
      const token = {};
      revalidation.current = token;
      try {
        const session = await loadSession(withRequestTimeout(signal, SESSION_TIMEOUT_MS));
        if (signal.aborted) return true;
        if (!sameAccess(sessionRef.current, session)) {
          onAccessChange();
          return true;
        }
        if (failure.status === 403 && source === "action" && session.role === "operator") {
          return false;
        }
        if (failure.status === 401) {
          if (source === "action") {
            // A refused save goes through the session's refusal path, which an open drawer holds with what was entered.
            onAccessChange(failure);
            return true;
          }
          if (!retriedInitialAuth.current) {
            retriedInitialAuth.current = true;
            setAttempt((current) => current + 1);
            return true;
          }
        }
        onAccessChange(failure);
        return true;
      } catch (sessionFailure) {
        if (signal.aborted) return true;
        onAccessChange(sessionFailure instanceof ApiError ? sessionFailure : failure);
        return true;
      } finally {
        if (revalidation.current === token) revalidation.current = null;
      }
    },
    [onAccessChange],
  );

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    const requestSignal = withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS);

    void readSummary(requestSignal).then(
      (next) => {
        if (controller.signal.aborted) return;
        if (!sameScope(next, workspaceId, memberId)) {
          setInitialError(true);
          onAccessChange();
          return;
        }
        retriedInitialAuth.current = false;
        setSummary(next);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          void revalidateAccess(failure, controller.signal, "initial");
        } else {
          setInitialError(true);
        }
      },
    );
    return () => controller.abort();
  }, [attempt, memberId, onAccessChange, revalidateAccess, workspaceId]);

  /** Reads the schedule again without a word, and says whether a run is under way. A failed read keeps what stands. */
  const refresh = useCallback(async (): Promise<boolean> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return false;
    const asked = requests.current;
    try {
      const next = await readSummary(withRequestTimeout(signal, SESSION_TIMEOUT_MS));
      if (signal.aborted) return false;
      if (!sameScope(next, workspaceId, memberId)) {
        onAccessChange();
        return false;
      }
      // A save or another page of runs that answered meanwhile is newer.
      if (asked !== requests.current) return next.running;
      // Older runs that someone is reading stay in place.
      setSummary((current) => (current && olderRef.current ? { ...next, runs: current.runs, nextBefore: current.nextBefore } : next));
      return next.running;
    } catch (failure) {
      if (!signal.aborted && isAuthError(failure)) void revalidateAccess(failure, signal, "action");
      return false;
    }
  }, [memberId, onAccessChange, revalidateAccess, workspaceId]);

  const running = summary?.running === true;
  useEffect(() => {
    if (!running) return;
    const interval = window.setInterval(() => void refresh(), REVALIDATE_INTERVAL_MS);
    return () => window.clearInterval(interval);
  }, [refresh, running]);

  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running) runEnded.current?.();
    wasRunning.current = running;
  }, [running]);

  async function run(action: Action, intervalHours?: number) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || !summary || pending.current) return;
    if (action === "save" && (!summary.configured || !isInterval(intervalHours))) return;
    if (action === "disable" && !summary.schedule?.enabled) return;
    if (action === "older" && !summary.nextBefore) return;

    const before = action === "older" ? summary.nextBefore ?? undefined : undefined;
    const update =
      action === "save" && intervalHours !== undefined
        ? { workspaceId, memberId, intervalHours, enabled: true }
        : action === "disable" && summary.schedule
          ? { workspaceId, memberId, intervalHours: summary.schedule.intervalHours, enabled: false }
          : undefined;
    pending.current = true;
    requests.current += 1;
    setBusy(action);
    setError("");
    try {
      const next = await readSummary(withRequestTimeout(signal), before, update);
      if (signal.aborted) return;
      if (!sameScope(next, workspaceId, memberId)) {
        onAccessChange();
        return;
      }
      setSummary(next);
      setOlder(action === "older");
      setBackfill(undefined);
      if (action === "save") {
        setEditing(false);
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        if ((await revalidateAccess(failure, signal, "action")) || signal.aborted) return;
      }
      const message = update ? t("connectors.githubSchedule.updateFailed") : t("connectors.githubSchedule.runsFailed");
      // The drawer shows a failed save beside its field; a failed disable or run page has no form open, so it is a toast.
      if (action === "save") setError(message);
      else toast.failed(message, { retry: () => void run(action) });
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(undefined);
    }
  }

  const retryInitial = useCallback(() => {
    setInitialError(false);
    setAttempt((current) => current + 1);
  }, []);

  function openEditor() {
    // WebKit does not focus a clicked button; the form returns focus to it on close.
    scheduleOpener.current?.focus();
    setError("");
    setEditing(true);
  }

  function closeEditor() {
    setEditing(false);
    setError("");
  }

  return {
    workspaceId, memberId, summary, enabled, running, changesSchedule, editing, busy, initialError, error, older, backfill,
    setBackfill, canBackfill, backfillSignal, scheduleOpener, lifetime, revalidateAccess, run, refresh, retryInitial,
    openEditor, closeEditor,
  };
}

export type GitHubScheduleState = ReturnType<typeof useGitHubSchedule>;

/** The schedule as a region, on Home for roles that cannot open the GitHub page. */
export default function GitHubSchedule({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const {
    workspaceId, memberId, summary, enabled, changesSchedule, editing, busy, initialError, error, older, backfill,
    setBackfill, canBackfill, backfillSignal, scheduleOpener, lifetime, revalidateAccess, run, retryInitial, openEditor,
    closeEditor,
  } = useGitHubSchedule(access, onAccessChange);
  // A failed first read is Home's one banner; its Retry reads the schedule again.
  useHomeRead("githubSchedule", { failed: !summary && initialError, hasResult: false, retry: retryInitial });

  // Without a GitHub connection there is nothing to schedule yet; the GitHub connection page says how to set it up.
  if (summary && !summary.configured && !summary.schedule) return null;

  const scheduleActions = summary && changesSchedule && (summary.configured || enabled) ? (
    <>
      {summary.configured && (
        <Button
          ref={scheduleOpener}
          label={enabled ? t("connectors.editSchedule") : t("connectors.enableSchedule")}
          variant="secondary"
          isDisabled={busy !== undefined}
          onClick={openEditor}
        />
      )}
      {enabled && (
        <Button
          label={t("connectors.githubSchedule.disableSchedule")}
          variant="secondary"
          isLoading={busy === "disable"}
          isDisabled={busy !== undefined}
          onClick={() => void run("disable")}
        />
      )}
    </>
  ) : undefined;

  const runHistoryActions = summary && (older || summary.nextBefore) ? (
    <>
      {older && (
        <Button
          label={t("connectors.githubSchedule.latestRuns")}
          variant="secondary"
          isLoading={busy === "latest"}
          isDisabled={busy !== undefined}
          onClick={() => void run("latest")}
        />
      )}
      {summary.nextBefore && (
        <Button
          label={t("connectors.githubSchedule.olderRuns")}
          variant="secondary"
          isLoading={busy === "older"}
          isDisabled={busy !== undefined}
          onClick={() => void run("older")}
        />
      )}
    </>
  ) : undefined;

  const hasScheduleFacts = Boolean(summary && (summary.configured || summary.schedule));

  return (
    <Region
      title={t("connectors.githubSchedule.githubSchedule")}
      mark={{ kind: "connector", id: "github" }}
      headingId="github-schedule-heading"
      isFocusTarget
      actions={scheduleActions}
    >
      {!summary ? (
        initialError ? (
          <Text color="secondary">{t("connectors.notAvailable")}</Text>
        ) : (
          <PendingBox label={t("connectors.githubSchedule.loadingSchedule")}>
            <ConnectionSkeletonBody />
          </PendingBox>
        )
      ) : (
        <>
          <ScheduleWarnings summary={summary} />
          {hasScheduleFacts && (
            <Facts>
              <MetadataListItem label={t("connectors.schedule")}>
                <LifecycleText kind="test" state={enabled ? "enabled" : "disabled"} />
              </MetadataListItem>
              {summary.configured && enabled && !summary.requiresScopeRefresh && summary.schedule?.nextRunAt && (
                <MetadataListItem label={t("connectors.nextRun")}>
                  <DateText value={summary.schedule.nextRunAt} withTime />
                </MetadataListItem>
              )}
              {summary.coverage && (
                <MetadataListItem label={t("connectors.githubSchedule.coverage")}>
                  <CollectionCoverageText coverage={summary.coverage} />
                </MetadataListItem>
              )}
              {summary.repositories && (
                <MetadataListItem label={t("connectors.repositories")}>
                  <Text hasTabularNumbers>
                    {t("connectors.githubSchedule.repositoriesComplete", {
                      complete: connectorCount(summary.repositories.complete),
                      selected: connectorCount(summary.repositories.selected),
                    })}
                  </Text>
                </MetadataListItem>
              )}
            </Facts>
          )}
          {canBackfill && backfill && backfillSignal && (
            <ContentStack>
              <GitHubWindow
                key={backfill.id}
                workspaceId={workspaceId}
                memberId={memberId}
                signal={backfillSignal}
                backfill={{
                  runId: backfill.id,
                  from: backfill.windowFrom,
                  until: backfill.windowUntil,
                  repositoryId: backfill.sourceScope?.repositoryId,
                }}
                onAccessFailure={(failure) => {
                  if (!isAuthError(failure)) return false;
                  const signal = lifetime.current?.signal;
                  if (!signal || signal.aborted) return true;
                  return revalidateAccess(failure, signal, "action");
                }}
              />
              <Actions>
                <Button label={t("connectors.githubSchedule.closeBackfill")} variant="ghost" onClick={() => setBackfill(undefined)} />
              </Actions>
            </ContentStack>
          )}
          {hasScheduleFacts && <Divider />}
          <Region
            level={3}
            title={t("connectors.githubSchedule.history")}
            headingId="github-runs-heading"
            actions={runHistoryActions}
          >
            {summary.runs.length ? (
              <DividerRows kind="log">
                {summary.runs.map((run) => (
                  <RunRow
                    key={run.id}
                    run={run}
                    onBackfill={
                      canBackfill && run.reason === "source_window_limit"
                        ? () => setBackfill(run)
                        : undefined
                    }
                  />
                ))}
              </DividerRows>
            ) : (
              <Text as="p" color="secondary">
                {t("connectors.githubSchedule.noRuns")}
              </Text>
            )}
          </Region>
        </>
      )}
      <OverlayPresence value={summary?.configured && editing ? summary : null}>
        {(activeSummary) => (
          <ScheduleDrawer
            isOpen
            enabled={activeSummary.schedule?.enabled === true}
            intervalHours={activeSummary.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS}
            busy={busy === "save"}
            error={error}
            onSave={(hours) => void run("save", hours)}
            onClose={closeEditor}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}

/** Whether the GitHub page shows the Schedule fact: until the first read answers, and then with a connection or a schedule. */
export function showsGitHubSchedule({ summary }: GitHubScheduleState): boolean {
  return !summary || summary.configured || Boolean(summary.schedule);
}

/** Why the schedule cannot run as saved: no GitHub App connection, or a schedule saved against another installation. */
function ScheduleWarnings({ summary }: { summary: Summary }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <>
      {!summary.configured && (
        <Banner
          status="warning"
          title={<Heading level={3}>{t("connectors.githubSchedule.unavailable")}</Heading>}
          description={t("connectors.githubSchedule.configure")}
        />
      )}
      {summary.requiresScopeRefresh && (
        <Banner
          status="warning"
          title={<Heading level={3}>{t("connectors.githubSchedule.changed")}</Heading>}
          description={t("connectors.githubSchedule.resave")}
        />
      )}
    </>
  );
}

/**
 * The next scheduled run once the schedule has answered for a connected installation: only while it is on and saved
 * against the current installation; `undefined` before that read, so the page falls back to the inventory's next run.
 */
export function scheduleNextRun({ summary, enabled }: GitHubScheduleState): string | null | undefined {
  if (!summary?.configured) return undefined;
  return enabled && !summary.requiresScopeRefresh ? summary.schedule?.nextRunAt ?? null : null;
}

/** The Schedule fact of the GitHub page: the interval, or Off. Its actions are in the page's menu, as on every connector. */
export function GitHubScheduleFact({ state }: { state: GitHubScheduleState }) {
  const { t } = useTranslation("evidence-connectors");
  const { summary, enabled } = state;
  if (!summary) {
    return state.initialError ? <Text color="secondary">{t("connectors.notAvailable")}</Text> : <CellPendingSkeleton />;
  }
  const interval = summary.schedule?.intervalHours;
  return <Text>{enabled && interval !== undefined ? intervalText(interval) : t("connectors.githubSchedule.off")}</Text>;
}

/** The schedule's place in the page's actions, for the roles that may change it. */
export function githubScheduleActions({ summary, enabled, changesSchedule, busy, openEditor, run }: GitHubScheduleState): ConnectorActions["schedule"] {
  if (!summary || !changesSchedule || (!summary.configured && !enabled)) return undefined;
  return {
    enabled,
    editDisabled: busy !== undefined || !summary.configured,
    disableDisabled: busy !== undefined,
    edit: openEditor,
    disable: () => void run("disable"),
  };
}

/** The schedule's interval form on the GitHub page: the shared connector `ScheduleDialog`. */
export function GitHubScheduleDialog({ state }: { state: GitHubScheduleState }) {
  const { t } = useTranslation("evidence-connectors");
  const { summary, editing, busy, error, run, closeEditor } = state;
  return (
    <OverlayPresence value={summary?.configured && editing ? summary : null}>
      {(activeSummary) => (
        <ScheduleDialog
          enabled={activeSummary.schedule?.enabled === true}
          intervalHours={activeSummary.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS}
          busy={busy === "save"}
          error={error}
          subtitle={t("connectors.githubSchedule.scheduleHint")}
          onSave={(hours) => void run("save", hours)}
          onClose={closeEditor}
        />
      )}
    </OverlayPresence>
  );
}

/**
 * One repository's scheduled run in one row: when it was due, what it read, why it stopped short, and what it found. It
 * opens the check it wrote.
 */
function RunLine({ run, repository, onBackfill }: { run: Run; repository?: string; onBackfill?: () => void }) {
  const { t } = useTranslation("evidence-connectors");
  const coverage = runCoverage(run);
  const reason = run.reason && RUN_REASONS.get(run.reason);
  const [first, ...others] = run.checkIds;
  return (
    <ProofRow
      tone={RESULT_TONES[run.result]}
      title={<DateText value={run.dueAt} withTime />}
      href={first && evidenceHref(first)}
      openHint={first && t("connectors.githubSchedule.checkLink", { id: first })}
      detail={(repository || reason) && (
        <InlineFacts items={[repository && <MachineText key="repository" type="inherit" color="inherit">{repository}</MachineText>, reason].filter(Boolean)} />
      )}
      body={others.length > 0 && (
        <InlineFacts items={others.map((id) => (
          <TextLink key={id} href={evidenceHref(id)}>{t("connectors.githubSchedule.checkLink", { id })}</TextLink>
        ))} />
      )}
      state={[CHECK_RESULT_FORMS[run.result].label, !run.complete && COVERAGE_FORMS[coverage].label].filter(Boolean).join(" · ")}
      action={onBackfill && { label: t("connectors.githubSchedule.backfill"), onClick: onBackfill }}
    />
  );
}

/**
 * The GitHub page's scheduled runs, newest first, each with its result, the check it wrote and a shorter backfill where
 * a run hit the source's window limit. A failed first read says so here, with Retry.
 */
export function GitHubRunHistory({ state, repositoryNames }: {
  state: GitHubScheduleState;
  /** Repository names by ID: a schedule writes one run per selected repository. */
  repositoryNames: ReadonlyMap<string, string>;
}) {
  const { t } = useTranslation("evidence-connectors");
  const {
    workspaceId, memberId, summary, initialError, busy, older, backfill, setBackfill, canBackfill, backfillSignal,
    lifetime, revalidateAccess, run, retryInitial,
  } = state;
  if (summary && !summary.configured && !summary.schedule) return null;

  const actions = summary && (older || summary.nextBefore) ? (
    <>
      {older && (
        <Button
          label={t("connectors.githubSchedule.latestRuns")}
          variant="secondary"
          isLoading={busy === "latest"}
          isDisabled={busy !== undefined}
          onClick={() => void run("latest")}
        />
      )}
      {summary.nextBefore && (
        <Button
          label={t("connectors.githubSchedule.olderRuns")}
          variant="secondary"
          isLoading={busy === "older"}
          isDisabled={busy !== undefined}
          onClick={() => void run("older")}
        />
      )}
    </>
  ) : undefined;

  return (
    <Region title={t("connectors.githubSchedule.history")} headingId="github-runs-heading" isFocusTarget actions={actions}>
      {!summary ? (
        initialError ? (
          <PageFailure kind="load" title={t("connectors.githubSchedule.loadFailed")} onRetry={retryInitial} />
        ) : (
          <PendingBox label={t("connectors.githubSchedule.loadingSchedule")}>
            <ConnectionSkeletonBody />
          </PendingBox>
        )
      ) : (
        <>
          <ScheduleWarnings summary={summary} />
          {canBackfill && backfill && backfillSignal && (
            <ContentStack>
              <GitHubWindow
                key={backfill.id}
                workspaceId={workspaceId}
                memberId={memberId}
                signal={backfillSignal}
                backfill={{
                  runId: backfill.id,
                  from: backfill.windowFrom,
                  until: backfill.windowUntil,
                  repositoryId: backfill.sourceScope?.repositoryId,
                }}
                onAccessFailure={(failure) => {
                  if (!isAuthError(failure)) return false;
                  const signal = lifetime.current?.signal;
                  if (!signal || signal.aborted) return true;
                  return revalidateAccess(failure, signal, "action");
                }}
              />
              <Actions>
                <Button label={t("connectors.githubSchedule.closeBackfill")} variant="ghost" onClick={() => setBackfill(undefined)} />
              </Actions>
            </ContentStack>
          )}
          {summary.runs.length ? (
            <ProofList label={t("connectors.githubSchedule.history")}>
              {summary.runs.map((item) => (
                <RunLine
                  key={item.id}
                  run={item}
                  repository={(item.sourceScope && repositoryNames.get(item.sourceScope.repositoryId)) ?? item.checks?.[0]?.repository}
                  onBackfill={canBackfill && item.reason === "source_window_limit" ? () => setBackfill(item) : undefined}
                />
              ))}
            </ProofList>
          ) : (
            <Text as="p" color="secondary">
              {t("connectors.githubSchedule.noRuns")}
            </Text>
          )}
        </>
      )}
    </Region>
  );
}
