import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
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
import { Actions, ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ItemLines, PageFailure, Region, RowWithAction } from "./ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "./ui/overlay/OverlayPresence";
import { CellPendingSkeleton, ConnectionSkeletonBody, PendingBox } from "./ui/states/PageSkeleton";
import ScheduleDialog, { intervalText } from "./connectors/ScheduleDialog";
import "./ui/icons";
import { evidenceHref } from "./WorkspaceOverview";
import { CheckResultBadge } from "./ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "./ui/status/CoverageText";
import { LifecycleText } from "./ui/status/LifecycleText";
import { reachesSection } from "./workspace-session/capabilities";
import { sameAccess } from "./shared/access";
import { isAuthError } from "./shared/apiError";
import { isRecord, isTimestamp } from "./shared/decoders";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "./shared/timeouts";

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

async function readSummary(signal: AbortSignal, before?: string, update?: Update): Promise<Summary> {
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
  const explanation = run.reason ? RUN_REASONS.get(run.reason) : undefined;
  const detailItems = [
    explanation && <Text key="explanation" type="supporting" color="secondary">{explanation}</Text>,
    ...run.checkIds.map((id) => (
      <Link key={id} href={evidenceHref(id)} hasUnderline>
        Check {id}
      </Link>
    )),
  ];
  const summary = (
    <ItemLines
      lead={(
        <InlineRow>
          <Text weight="semibold">
            Due <DateText value={run.dueAt} withTime />
          </Text>
          <CheckResultBadge result={run.result} />
          <CoverageText coverage={runCoverage(run)} />
        </InlineRow>
      )}
      supporting={(
        <InlineFacts
          items={[
            <Fragment key="observed">Observed <DateText value={run.observedAt} withTime /></Fragment>,
            <Fragment key="window">
              Window <DateText value={run.windowFrom} withTime /> to <DateText value={run.windowUntil} withTime />
            </Fragment>,
            <Fragment key="rule">Rule version {run.ruleVersion}</Fragment>,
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
          label="Backfill a shorter window"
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
export function useGitHubSchedule(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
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
  const [backfill, setBackfill] = useState<Run>();
  const pending = useRef(false);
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
            onAccessChange();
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
      const message = update ? "Could not update the schedule. Try again." : "Could not load runs. Try again.";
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
    workspaceId, memberId, summary, enabled, changesSchedule, editing, busy, initialError, error, older, backfill,
    setBackfill, canBackfill, backfillSignal, scheduleOpener, lifetime, revalidateAccess, run, retryInitial, openEditor,
    closeEditor,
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
          label={enabled ? "Edit schedule" : "Enable schedule"}
          variant="secondary"
          isDisabled={busy !== undefined}
          onClick={openEditor}
        />
      )}
      {enabled && (
        <Button
          label="Disable schedule"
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
          label="Latest runs"
          variant="secondary"
          isLoading={busy === "latest"}
          isDisabled={busy !== undefined}
          onClick={() => void run("latest")}
        />
      )}
      {summary.nextBefore && (
        <Button
          label="Older runs"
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
      title="GitHub schedule"
      mark={{ kind: "connector", id: "github" }}
      headingId="github-schedule-heading"
      isFocusTarget
      actions={scheduleActions}
    >
      {!summary ? (
        initialError ? (
          <Text color="secondary">Not available</Text>
        ) : (
          <PendingBox label="Loading GitHub schedule">
            <ConnectionSkeletonBody />
          </PendingBox>
        )
      ) : (
        <>
          {!summary.configured && (
            <Banner
              status="warning"
              title={<Heading level={3}>GitHub connection unavailable</Heading>}
              description="Configure a GitHub App connection to schedule checks."
            />
          )}
          {summary.requiresScopeRefresh && (
            <Banner
              status="warning"
              title={<Heading level={3}>GitHub schedule connection changed</Heading>}
              description="Save the schedule again to use the current GitHub App installation."
            />
          )}
          {hasScheduleFacts && (
            <Facts>
              <MetadataListItem label="Schedule">
                <LifecycleText kind="test" state={enabled ? "enabled" : "disabled"} />
              </MetadataListItem>
              {summary.configured && enabled && !summary.requiresScopeRefresh && summary.schedule?.nextRunAt && (
                <MetadataListItem label="Next run">
                  <DateText value={summary.schedule.nextRunAt} withTime />
                </MetadataListItem>
              )}
              {summary.coverage && (
                <MetadataListItem label="Coverage">
                  <CollectionCoverageText coverage={summary.coverage} />
                </MetadataListItem>
              )}
              {summary.repositories && (
                <MetadataListItem label="Repositories">
                  <Text hasTabularNumbers>
                    {summary.repositories.complete} of {summary.repositories.selected} selected repositories complete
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
                <Button label="Close backfill" variant="ghost" onClick={() => setBackfill(undefined)} />
              </Actions>
            </ContentStack>
          )}
          {hasScheduleFacts && <Divider />}
          <Region
            level={3}
            title="Run history"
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
                Scheduled runs will appear here.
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

const SCHEDULE_SUBTITLE = "Scheduled runs collect from the last complete checkpoint, in UTC.";

/** Whether the GitHub page shows the Schedule fact: until the first read answers, and then with a connection or a schedule. */
export function showsGitHubSchedule({ summary }: GitHubScheduleState): boolean {
  return !summary || summary.configured || Boolean(summary.schedule);
}

/**
 * The next scheduled run once the schedule has answered: only while it is on, connected and saved against the current
 * installation; `undefined` before the first read, so the page can fall back to the inventory's next run.
 */
export function scheduleNextRun({ summary, enabled }: GitHubScheduleState): string | null | undefined {
  if (!summary) return undefined;
  return summary.configured && enabled && !summary.requiresScopeRefresh ? summary.schedule?.nextRunAt ?? null : null;
}

/**
 * The GitHub page's header action while the schedule is off (DESIGN.md "Connection page"): `Enable schedule`, visible.
 * Once it is on, its actions sit beside the Schedule fact.
 */
export function EnableGitHubSchedule({ state }: { state: GitHubScheduleState }) {
  const { summary, enabled, changesSchedule, busy, scheduleOpener, openEditor } = state;
  if (!summary?.configured || enabled || !changesSchedule) return null;
  return (
    <Button
      ref={scheduleOpener}
      label="Enable schedule"
      variant="secondary"
      isDisabled={busy !== undefined}
      onClick={openEditor}
    />
  );
}

/**
 * The Schedule fact of the GitHub page: the interval, or Off, with its quiet Edit and Disable actions beside it while it
 * is on, for the roles that may change it.
 */
export function GitHubScheduleFact({ state }: { state: GitHubScheduleState }) {
  const { summary, enabled, changesSchedule, busy, scheduleOpener, openEditor, run } = state;
  if (!summary) {
    return state.initialError ? <Text color="secondary">Not available</Text> : <CellPendingSkeleton />;
  }
  const interval = summary.schedule?.intervalHours;
  if (!enabled || interval === undefined) return <Text>Off</Text>;
  return (
    <InlineRow>
      <Text>{intervalText(interval)}</Text>
      {changesSchedule && summary.configured && (
        <Button
          ref={scheduleOpener}
          label="Edit schedule"
          variant="ghost"
          isDisabled={busy !== undefined}
          onClick={openEditor}
        />
      )}
      {changesSchedule && (
        <Button
          label="Disable schedule"
          variant="ghost"
          isLoading={busy === "disable"}
          isDisabled={busy !== undefined}
          onClick={() => void run("disable")}
        />
      )}
    </InlineRow>
  );
}

/** The schedule's interval form on the GitHub page: the shared connector `ScheduleDialog`. */
export function GitHubScheduleDialog({ state }: { state: GitHubScheduleState }) {
  const { summary, editing, busy, error, run, closeEditor } = state;
  return (
    <OverlayPresence value={summary?.configured && editing ? summary : null}>
      {(activeSummary) => (
        <ScheduleDialog
          enabled={activeSummary.schedule?.enabled === true}
          intervalHours={activeSummary.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS}
          busy={busy === "save"}
          error={error}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => void run("save", hours)}
          onClose={closeEditor}
        />
      )}
    </OverlayPresence>
  );
}

/**
 * The GitHub page's scheduled runs: what the schedule covered, each run with its result and window, and a shorter
 * backfill where a run hit the source's window limit. A failed first read says so here, with Retry.
 */
export function GitHubRunHistory({ state }: { state: GitHubScheduleState }) {
  const {
    workspaceId, memberId, summary, initialError, busy, older, backfill, setBackfill, canBackfill, backfillSignal,
    lifetime, revalidateAccess, run, retryInitial,
  } = state;
  if (summary && !summary.configured && !summary.schedule) return null;

  const actions = summary && (older || summary.nextBefore) ? (
    <>
      {older && (
        <Button
          label="Latest runs"
          variant="secondary"
          isLoading={busy === "latest"}
          isDisabled={busy !== undefined}
          onClick={() => void run("latest")}
        />
      )}
      {summary.nextBefore && (
        <Button
          label="Older runs"
          variant="secondary"
          isLoading={busy === "older"}
          isDisabled={busy !== undefined}
          onClick={() => void run("older")}
        />
      )}
    </>
  ) : undefined;

  return (
    <Region title="Run history" headingId="github-runs-heading" isFocusTarget actions={actions}>
      {!summary ? (
        initialError ? (
          <PageFailure kind="load" title="Could not load the GitHub schedule" onRetry={retryInitial} />
        ) : (
          <PendingBox label="Loading GitHub schedule">
            <ConnectionSkeletonBody />
          </PendingBox>
        )
      ) : (
        <>
          {!summary.configured && (
            <Banner
              status="warning"
              title={<Heading level={3}>GitHub connection unavailable</Heading>}
              description="Configure a GitHub App connection to schedule checks."
            />
          )}
          {summary.requiresScopeRefresh && (
            <Banner
              status="warning"
              title={<Heading level={3}>GitHub schedule connection changed</Heading>}
              description="Save the schedule again to use the current GitHub App installation."
            />
          )}
          {(summary.coverage || summary.repositories) && (
            <Facts>
              {summary.coverage && (
                <MetadataListItem label="Coverage">
                  <CollectionCoverageText coverage={summary.coverage} />
                </MetadataListItem>
              )}
              {summary.repositories && (
                <MetadataListItem label="Repositories">
                  <Text hasTabularNumbers>
                    {summary.repositories.complete} of {summary.repositories.selected} selected repositories complete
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
                <Button label="Close backfill" variant="ghost" onClick={() => setBackfill(undefined)} />
              </Actions>
            </ContentStack>
          )}
          {summary.runs.length ? (
            <DividerRows kind="log">
              {summary.runs.map((item) => (
                <RunRow
                  key={item.id}
                  run={item}
                  onBackfill={
                    canBackfill && item.reason === "source_window_limit"
                      ? () => setBackfill(item)
                      : undefined
                  }
                />
              ))}
            </DividerRows>
          ) : (
            <Text as="p" color="secondary">
              Scheduled runs will appear here.
            </Text>
          )}
        </>
      )}
    </Region>
  );
}
