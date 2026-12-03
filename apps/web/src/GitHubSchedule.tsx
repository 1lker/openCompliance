import { Banner } from "@astryxdesign/core/Banner";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "./api";
import type { components } from "./generated/schema";
import GitHubWindow from "./GitHubWindow";
import type { ScheduleSnapshot } from "./overview-workflow/workflowState";
import { CheckResult, CheckTimestamp, evidenceHref } from "./WorkspaceOverview";

const schedulePath = "/api/connectors/github/schedule";
const maxIntervalHours = 168;
const defaultIntervalHours = 24;
const runMessages = new Map([
  ["checkpoint_ahead", "The collection checkpoint already reached this cutoff."],
  ["checkpoint_changed", "Another collection advanced the checkpoint."],
  ["evidence_unavailable", "Some captured evidence could not be read."],
  ["no_changes", "No pull requests merged during this window."],
  ["source_rate_limited", "GitHub rate limited collection."],
  ["source_unavailable", "GitHub was unavailable during collection."],
  ["source_timeout", "GitHub collection timed out."],
  ["source_window_limit", "The window exceeded the pull request limit."],
  ["source_page_limit", "GitHub comparison pagination reached its limit."],
  ["source_scope_unavailable", "GitHub denied a permission needed for collection."],
  ["source_scope_changed", "The connected repository changed. Update the schedule to use it."],
  ["source_authentication_failed", "GitHub App authentication failed."],
  ["source_coverage_incomplete", "GitHub returned incomplete source data."],
]);

type Schedule = components["schemas"]["ScheduleSettings"];
type Run = components["schemas"]["ScheduleRun"];
type Summary = components["schemas"]["ScheduleResponse"];
type Update = components["schemas"]["ScheduleRequest"];
type Action = "save" | "disable" | "older" | "latest";

function isRecord(input: unknown): input is Record<string, unknown> {
  return typeof input === "object" && input !== null && !Array.isArray(input);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= maxIntervalHours;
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

function RunRow({ run, onBackfill }: { run: Run; onBackfill?: () => void }) {
  const explanation = run.reason ? runMessages.get(run.reason) : undefined;
  return (
    <ListItem
      label={
        <Text weight="semibold">
          Due <CheckTimestamp value={run.dueAt} />
        </Text>
      }
      description={
        <VStack as="span" gap={1.5}>
          <HStack as="span" gap={3} wrap="wrap" vAlign="center">
            <HStack as="span" gap={1} vAlign="center">
              <Text type="supporting">Result</Text>
              <CheckResult status={run.result} />
            </HStack>
            <HStack as="span" gap={1} vAlign="center">
              <Text type="supporting">Coverage</Text>
              <Badge
                label={run.complete ? "Complete" : "Incomplete"}
                variant={run.complete ? "neutral" : "warning"}
              />
            </HStack>
          </HStack>
          <Text type="supporting" color="secondary">
            Observed <CheckTimestamp value={run.observedAt} /> · Window{" "}
            <CheckTimestamp value={run.windowFrom} /> to <CheckTimestamp value={run.windowUntil} /> · Rule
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
  const [interval, setInterval] = useState(String(defaultIntervalHours));
  const [busy, setBusy] = useState<Action>();
  const [initialError, setInitialError] = useState(false);
  const [unavailable, setUnavailable] = useState(false);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [older, setOlder] = useState(false);
  const [backfill, setBackfill] = useState<Run>();
  const pending = useRef(false);
  const revalidation = useRef<object | null>(null);
  const retriedInitialAuth = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const intervalHours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(intervalHours);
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
        setInterval(String(next.schedule?.intervalHours ?? defaultIntervalHours));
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

  async function run(action: Action) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || !summary || pending.current) return;
    if (action === "save" && (!summary.configured || !valid)) return;
    if (action === "disable" && !summary.schedule?.enabled) return;
    if (action === "older" && !summary.nextBefore) return;

    const before = action === "older" ? summary.nextBefore ?? undefined : undefined;
    const update =
      action === "save"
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
      if (update) setInterval(String(next.schedule?.intervalHours ?? defaultIntervalHours));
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

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void run("save");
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
                <Badge label={enabled ? "Enabled" : "Disabled"} />
              </MetadataListItem>
              {summary.configured && enabled && !summary.requiresScopeRefresh && summary.schedule?.nextRunAt && (
                <MetadataListItem label="Next run">
                  <CheckTimestamp value={summary.schedule.nextRunAt} />
                </MetadataListItem>
              )}
            </MetadataList>
          )}
          {(summary.configured || enabled) && (
            <form onSubmit={save}>
              <VStack gap={3} maxWidth="26rem">
                {summary.configured && (
                  <TextInput
                    label="Interval (hours)"
                    type="text"
                    inputMode="numeric"
                    description="Enter a whole number from 1 to 168."
                    value={interval}
                    onChange={setInterval}
                    isDisabled={busy !== undefined}
                  />
                )}
                <HStack gap={2} wrap="wrap">
                  {summary.configured && (
                    <Button
                      type="submit"
                      label={enabled ? "Update schedule" : "Enable schedule"}
                      variant="primary"
                      isLoading={busy === "save"}
                      isDisabled={!valid || busy !== undefined}
                    />
                  )}
                  {enabled && (
                    <Button
                      label="Disable schedule"
                      isLoading={busy === "disable"}
                      isDisabled={busy !== undefined}
                      onClick={() => void run("disable")}
                    />
                  )}
                </HStack>
              </VStack>
            </form>
          )}
          {error && (
            <Text as="p" role="alert">
              {error}
            </Text>
          )}
          {canBackfill && backfill && backfillSignal && (
            <VStack gap={3} maxWidth="34rem" hAlign="start">
              <GitHubWindow
                key={backfill.id}
                workspaceId={workspaceId}
                memberId={memberId}
                signal={backfillSignal}
                backfill={{ runId: backfill.id, from: backfill.windowFrom, until: backfill.windowUntil }}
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
    </VStack>
  );
}
