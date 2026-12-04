import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "./api";
import type { components } from "./generated/schema";
import { CollectionCoverageText } from "./collection-coverage/CollectionCoverageText";
import { isCoverageLag, RUN_REASONS } from "./collection-coverage/coverageText";
import { decodeRollUp, type RepositoryRollUp } from "./github-connection/repositories";
import GitHubWindow from "./GitHubWindow";
import ScheduleDrawer, { isInterval } from "./github-schedule/ScheduleDrawer";
import type { ScheduleSnapshot } from "./overview-workflow/workflowState";
import { DateText } from "./ui/DateText";
import "./ui/icons";
import { evidenceHref } from "./WorkspaceOverview";
import { CheckResultBadge } from "./ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "./ui/status/CoverageText";

const schedulePath = "/api/connectors/github/schedule";
const defaultIntervalHours = 24;

type Schedule = components["schemas"]["ScheduleSettings"];
type Run = components["schemas"]["ScheduleRun"];
type Summary = components["schemas"]["ScheduleResponse"] & { repositories?: RepositoryRollUp | null };
type Update = components["schemas"]["ScheduleRequest"];
type Action = "save" | "disable" | "older" | "latest";

function isRecord(input: unknown): input is Record<string, unknown> {
  return typeof input === "object" && input !== null && !Array.isArray(input);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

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

function isAccessError(failure: unknown): failure is ApiError {
  return failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
}

function sameAccess(
  session: WorkspaceAccess,
  workspaceId: string,
  memberId: string,
  role: WorkspaceAccess["role"],
) {
  return (
    session.workspaceId === workspaceId &&
    session.memberId === memberId &&
    session.role === role
  );
}

/** A complete run covered its window; an incomplete one that still recorded checks covered part of it. */
function runCoverage(run: Run): Coverage {
  if (run.complete) return "covered";
  return run.checkIds.length > 0 ? "partial" : "not_covered";
}

function RunRow({ run, onBackfill }: { run: Run; onBackfill?: () => void }) {
  const explanation = run.reason ? RUN_REASONS.get(run.reason) : undefined;
  return (
    <ListItem
      label={
        <Text weight="semibold">
          Due <DateText value={run.dueAt} withTime />
        </Text>
      }
      description={
        <VStack as="span" gap={1.5}>
          <HStack as="span" gap={3} wrap="wrap" vAlign="center">
            <HStack as="span" gap={1} vAlign="center">
              <Text type="supporting">Result</Text>
              <CheckResultBadge result={run.result} />
            </HStack>
            <HStack as="span" gap={1} vAlign="center">
              <Text type="supporting">Coverage</Text>
              <CoverageText coverage={runCoverage(run)} />
            </HStack>
          </HStack>
          <Text type="supporting" color="secondary">
            Observed <DateText value={run.observedAt} withTime /> · Window{" "}
            <DateText value={run.windowFrom} withTime /> to <DateText value={run.windowUntil} withTime /> · Rule
            version {run.ruleVersion}
          </Text>
          {explanation && (
            <Text type="supporting" color="secondary">
              {explanation}
            </Text>
          )}
          {run.checkIds.length > 0 && (
            <HStack as="span" wrap="wrap" gap={2}>
              {run.checkIds.map((id) => (
                <Link key={id} href={evidenceHref(id)} hasUnderline>
                  Check {id}
                </Link>
              ))}
            </HStack>
          )}
          {onBackfill && (
            <Button label="Backfill a shorter window" size="sm" variant="secondary" onClick={onBackfill} />
          )}
        </VStack>
      }
    />
  );
}

export default function GitHubSchedule({
  access,
  onAccessChange,
  onSnapshot,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onSnapshot?: (snapshot: ScheduleSnapshot) => void;
}) {
  const { workspaceId, memberId, role } = access;
  const [summary, setSummary] = useState<Summary>();
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState<Action>();
  const [initialError, setInitialError] = useState(false);
  const [unavailable, setUnavailable] = useState(false);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [older, setOlder] = useState(false);
  const [backfill, setBackfill] = useState<Run>();
  const pending = useRef(false);
  const scheduleOpener = useRef<HTMLButtonElement>(null);
  const revalidation = useRef<object | null>(null);
  const retriedInitialAuth = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const enabled = summary?.schedule?.enabled === true;
  const canBackfill = summary?.configured === true && !summary.requiresScopeRefresh;
  const backfillSignal = lifetime.current?.signal;

  const revalidateAccess = useCallback(
    async (failure: ApiError, signal: AbortSignal, source: "initial" | "action"): Promise<boolean> => {
      if (signal.aborted || revalidation.current !== null) return true;
      const token = {};
      revalidation.current = token;
      try {
        const session = await loadSession(AbortSignal.any([signal, AbortSignal.timeout(5_000)]));
        if (signal.aborted) return true;
        if (!sameAccess(session, workspaceId, memberId, role)) {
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
    [memberId, onAccessChange, role, workspaceId],
  );

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    const requestSignal = AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]);

    void readSummary(requestSignal).then(
      (next) => {
        if (controller.signal.aborted) return;
        if (!sameScope(next, workspaceId, memberId)) {
          onAccessChange();
          return;
        }
        retriedInitialAuth.current = false;
        setUnavailable(false);
        setSummary(next);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAccessError(failure)) {
          void revalidateAccess(failure, controller.signal, "initial");
        } else {
          if (failure instanceof ApiError && failure.status === 404) {
            setUnavailable(true);
          }
          setInitialError(true);
        }
      },
    );
    return () => controller.abort();
  }, [attempt, memberId, onAccessChange, revalidateAccess, workspaceId]);

  useEffect(() => {
    if (!onSnapshot) return;
    if (summary) {
      onSnapshot({
        phase: "ready",
        configured: summary.configured,
        enabled: summary.schedule?.enabled === true,
        requiresScopeRefresh: summary.requiresScopeRefresh,
        coverage: summary.coverage,
      });
      return;
    }
    if (unavailable) {
      onSnapshot({ phase: "unavailable" });
      return;
    }
    if (initialError) {
      onSnapshot({ phase: "error" });
      return;
    }
    onSnapshot({ phase: "loading" });
  }, [initialError, onSnapshot, summary, unavailable]);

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
      const next = await readSummary(AbortSignal.any([signal, AbortSignal.timeout(10_000)]), before, update);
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
        scheduleOpener.current?.focus();
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (isAccessError(failure)) {
        if ((await revalidateAccess(failure, signal, "action")) || signal.aborted) return;
      }
      setError(update ? "Could not update the schedule. Try again." : "Could not load runs. Try again.");
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(undefined);
    }
  }

  return (
    <VStack
      as="section"
      gap={2}
      className="workspace-overview overview-workflow-section"
      aria-labelledby="github-schedule-heading"
    >
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
        <Heading level={2} id="github-schedule-heading" tabIndex={-1}>
          GitHub schedule
        </Heading>
        {summary && (summary.configured || enabled) && (
          <HStack gap={2} wrap="wrap">
            {summary.configured && (
              <Button
                ref={scheduleOpener}
                label={enabled ? "Edit schedule" : "Enable schedule"}
                variant="secondary"
                isDisabled={busy !== undefined}
                onClick={() => {
                  // WebKit does not focus a clicked button; the drawer returns focus to it on close.
                  scheduleOpener.current?.focus();
                  setError("");
                  setEditing(true);
                }}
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
          </HStack>
        )}
      </HStack>

      {!summary ? (
        initialError ? (
          <Banner
            status="error"
            title="Could not load the GitHub schedule"
            role="alert"
            endContent={
              <Button
                label="Retry"
                onClick={() => {
                  setInitialError(false);
                  setUnavailable(false);
                  setAttempt((current) => current + 1);
                }}
              />
            }
          />
        ) : (
          <Spinner label="Loading GitHub schedule" />
        )
      ) : (
        <VStack gap={4} className="overview-surface overview-surface-padded">
          {!summary.configured && (
            <Banner
              status="warning"
              title="GitHub connection unavailable"
              description="Configure a GitHub App connection to schedule checks."
            />
          )}
          {summary.requiresScopeRefresh && (
            <Banner
              status="warning"
              title="GitHub schedule connection changed"
              description="Save the schedule again to use the current GitHub App installation."
            />
          )}
          {(summary.configured || summary.schedule) && (
            <MetadataList columns="multi">
              <MetadataListItem label="Schedule">
                <Text type="body">{enabled ? "Enabled" : "Disabled"}</Text>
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
                  <Text type="body" hasTabularNumbers>
                    {summary.repositories.complete} of {summary.repositories.selected} selected repositories complete
                  </Text>
                </MetadataListItem>
              )}
            </MetadataList>
          )}
          {error && !editing && <Banner status="error" role="alert" title={error} />}
          {canBackfill && backfill && backfillSignal && (
            <VStack gap={3} maxWidth="34rem" hAlign="start">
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
                  if (!isAccessError(failure)) return false;
                  const signal = lifetime.current?.signal;
                  if (!signal || signal.aborted) return true;
                  return revalidateAccess(failure, signal, "action");
                }}
              />
              <Button label="Close backfill" variant="ghost" onClick={() => setBackfill(undefined)} />
            </VStack>
          )}
          <VStack gap={3} as="section" aria-labelledby="github-runs-heading">
            <Heading level={3} id="github-runs-heading">
              Run history
            </Heading>
            {summary.runs.length ? (
              <List density="compact" hasDividers edge="flush">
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
              </List>
            ) : (
              <Text as="p" color="secondary">
                Scheduled runs will appear here.
              </Text>
            )}
            {(older || summary.nextBefore) && (
              <HStack gap={2} wrap="wrap">
                {older && (
                  <Button
                    label="Latest runs"
                    size="sm"
                    isLoading={busy === "latest"}
                    isDisabled={busy !== undefined}
                    onClick={() => void run("latest")}
                  />
                )}
                {summary.nextBefore && (
                  <Button
                    label="Older runs"
                    size="sm"
                    isLoading={busy === "older"}
                    isDisabled={busy !== undefined}
                    onClick={() => void run("older")}
                  />
                )}
              </HStack>
            )}
          </VStack>
        </VStack>
      )}
      {summary?.configured && (
        <ScheduleDrawer
          isOpen={editing}
          enabled={enabled}
          intervalHours={summary.schedule?.intervalHours ?? defaultIntervalHours}
          busy={busy === "save"}
          error={editing ? error : ""}
          onSave={(hours) => void run("save", hours)}
          onClose={() => {
            setEditing(false);
            setError("");
            scheduleOpener.current?.focus();
          }}
        />
      )}
    </VStack>
  );
}
