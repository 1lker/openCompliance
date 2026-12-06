import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "./api";
import type { components } from "./generated/schema";
import { CollectionCoverageText } from "./collection-coverage/CollectionCoverageText";
import { isCoverageLag, RUN_REASONS } from "./collection-coverage/coverageText";
import { decodeRollUp } from "./github-connection/repositories";
import GitHubWindow from "./GitHubWindow";
import ScheduleDrawer, { DEFAULT_INTERVAL_HOURS, isInterval } from "./github-schedule/ScheduleDrawer";
import { useIsNarrow } from "./my-work/useIsNarrow";
import { DateText } from "./ui/DateText";
import { Fact } from "./ui/Fact";
import { Panel } from "./ui/Panel";
import { Region } from "./ui/Region";
import "./ui/icons";
import { evidenceHref } from "./WorkspaceOverview";
import { CheckResultBadge } from "./ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "./ui/status/CoverageText";
import { LifecycleText } from "./ui/status/LifecycleText";
import { reachesSection } from "./workspace-session/capabilities";
import { sameAccess } from "./workspace-session/selectors";

const schedulePath = "/api/connectors/github/schedule";
const SKELETON_FACTS = [0, 1, 2];
const SKELETON_RUNS = [0, 1];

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

/** A complete run covered its window; an incomplete one that still recorded checks covered part of it. */
function runCoverage(run: Run): Coverage {
  if (run.complete) return "covered";
  return run.checkIds.length > 0 ? "partial" : "not_covered";
}

/** First-load placeholder matching the schedule facts strip and run history list. */
function ScheduleSkeleton({ narrow }: { narrow: boolean }) {
  const facts = SKELETON_FACTS.map((item) => (
    <VStack key={item} gap={1}>
      <Skeleton width={narrow ? "35%" : "calc(var(--spacing-12) * 1.5)"} height="var(--spacing-3)" radius={1} />
      <Skeleton width={narrow ? "70%" : "calc(var(--spacing-12) * 2.5)"} height="var(--spacing-4)" radius={1} />
    </VStack>
  ));

  return (
    <Panel aria-busy="true">
      <VisuallyHidden role="status">Loading GitHub schedule</VisuallyHidden>
      <VStack gap={4} aria-hidden="true">
        {narrow ? <VStack gap={3}>{facts}</VStack> : <HStack gap={4} wrap="wrap">{facts}</HStack>}
        <Divider />
        <VStack gap={3}>
          <Skeleton width={narrow ? "45%" : "calc(var(--spacing-12) * 2.5)"} height="var(--spacing-5)" radius={1} />
          <VStack gap={2}>
            {SKELETON_RUNS.map((row) => (
              <VStack key={row} gap={1}>
                <Skeleton width={row === 0 ? "65%" : "55%"} height="var(--spacing-4)" radius={1} />
                <Skeleton width={row === 0 ? "80%" : "70%"} height="var(--spacing-3)" radius={1} />
              </VStack>
            ))}
          </VStack>
        </VStack>
      </VStack>
    </Panel>
  );
}

function RunRow({ run, narrow, onBackfill }: { run: Run; narrow: boolean; onBackfill?: () => void }) {
  const explanation = run.reason ? RUN_REASONS.get(run.reason) : undefined;
  const hasDetail = Boolean(explanation) || run.checkIds.length > 0;
  const backfillButton = onBackfill ? (
    <Button
      label="Backfill a shorter window"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      onClick={onBackfill}
    />
  ) : undefined;
  const summaryLines = (
    <VStack gap={1}>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact>Observed <DateText value={run.observedAt} withTime /></Fact>
        <Fact>
          Window <DateText value={run.windowFrom} withTime /> to <DateText value={run.windowUntil} withTime />
        </Fact>
        <Fact>Rule version {run.ruleVersion}</Fact>
      </Text>
      {hasDetail && (
        <Text as="p" type="supporting" color="secondary" className="oc-facts-line">
          {explanation && <Fact><span>{explanation}</span></Fact>}
          {run.checkIds.map((id) => (
            <Fact key={id}>
              <Link href={evidenceHref(id)} hasUnderline>
                Check {id}
              </Link>
            </Fact>
          ))}
        </Text>
      )}
    </VStack>
  );
  return (
    <ListItem
      label={
        <HStack as="span" gap={1.5} wrap="wrap" vAlign="center">
          <Text weight="semibold">
            Due <DateText value={run.dueAt} withTime />
          </Text>
          <CheckResultBadge result={run.result} />
          <CoverageText coverage={runCoverage(run)} />
        </HStack>
      }
      description={
        narrow && backfillButton ? (
          <VStack gap={2}>
            {summaryLines}
            {backfillButton}
          </VStack>
        ) : (
          summaryLines
        )
      }
      endContent={!narrow ? backfillButton : undefined}
    />
  );
}

export default function GitHubSchedule({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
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
  const [attempt, setAttempt] = useState(0);
  const [older, setOlder] = useState(false);
  const [backfill, setBackfill] = useState<Run>();
  const pending = useRef(false);
  const scheduleOpener = useRef<HTMLButtonElement>(null);
  const revalidation = useRef<object | null>(null);
  const retriedInitialAuth = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const enabled = summary?.schedule?.enabled === true;
  const canBackfill = summary?.configured === true && !summary.requiresScopeRefresh
    && reachesSection(access, "backfillGitHubWindow");
  const backfillSignal = lifetime.current?.signal;

  const revalidateAccess = useCallback(
    async (failure: ApiError, signal: AbortSignal, source: "initial" | "action"): Promise<boolean> => {
      if (signal.aborted || revalidation.current !== null) return true;
      const token = {};
      revalidation.current = token;
      try {
        const session = await loadSession(AbortSignal.any([signal, AbortSignal.timeout(5_000)]));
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
    const requestSignal = AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]);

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
        if (isAccessError(failure)) {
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

  // Without a GitHub connection there is nothing to schedule yet; the GitHub connection page says how to set it up.
  if (summary && !summary.configured && !summary.schedule) return null;

  const scheduleActions = summary && changesSchedule && (summary.configured || enabled) ? (
    <>
      {summary.configured && (
        <Button
          ref={scheduleOpener}
          label={enabled ? "Edit schedule" : "Enable schedule"}
          variant="secondary"
          width={narrow ? "100%" : undefined}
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
          width={narrow ? "100%" : undefined}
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
          width={narrow ? "100%" : undefined}
          isLoading={busy === "latest"}
          isDisabled={busy !== undefined}
          onClick={() => void run("latest")}
        />
      )}
      {summary.nextBefore && (
        <Button
          label="Older runs"
          variant="secondary"
          width={narrow ? "100%" : undefined}
          isLoading={busy === "older"}
          isDisabled={busy !== undefined}
          onClick={() => void run("older")}
        />
      )}
    </>
  ) : undefined;

  const scheduleFacts = summary && (summary.configured || summary.schedule) ? (
    <>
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
          <Text type="body" hasTabularNumbers>
            {summary.repositories.complete} of {summary.repositories.selected} selected repositories complete
          </Text>
        </MetadataListItem>
      )}
    </>
  ) : undefined;

  return (
    <Region
      title="GitHub schedule"
      mark={{ kind: "connector", id: "github" }}
      headingId="github-schedule-heading"
      isFocusTarget
      className="workspace-overview overview-workflow-section"
      actions={!narrow ? scheduleActions : undefined}
    >
      {narrow && scheduleActions && <VStack gap={2}>{scheduleActions}</VStack>}

      {!summary ? (
        initialError ? (
          <Banner
            status="error"
            title={<Heading level={3}>Could not load the GitHub schedule</Heading>}
            role="alert"
            endContent={
              <Button
                label="Retry"
                variant="secondary"
                onClick={() => {
                  setInitialError(false);
                  setAttempt((current) => current + 1);
                }}
              />
            }
          />
        ) : (
          <ScheduleSkeleton narrow={narrow} />
        )
      ) : (
        <Panel>
          <VStack gap={4}>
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
            {scheduleFacts && (
              narrow ? (
                <MetadataList label={{ position: "top" }}>{scheduleFacts}</MetadataList>
              ) : (
                <MetadataList orientation="horizontal" label={{ position: "top" }} columns="multi">
                  {scheduleFacts}
                </MetadataList>
              )
            )}
            {error && !editing && (
              <Banner status="error" role="alert" title={<Heading level={3}>{error}</Heading>} />
            )}
            {canBackfill && backfill && backfillSignal && (
              <VStack gap={3} maxWidth="42rem" hAlign="start">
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
            {scheduleFacts && <Divider />}
            <Region
              level={3}
              title="Run history"
              headingId="github-runs-heading"
              actions={!narrow ? runHistoryActions : undefined}
            >
              {narrow && runHistoryActions && <VStack gap={2}>{runHistoryActions}</VStack>}
              {summary.runs.length ? (
                <List hasDividers edge="flush">
                  {summary.runs.map((run) => (
                    <RunRow
                      key={run.id}
                      run={run}
                      narrow={narrow}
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
            </Region>
          </VStack>
        </Panel>
      )}
      {summary?.configured && (
        <ScheduleDrawer
          isOpen={editing}
          enabled={enabled}
          intervalHours={summary.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS}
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
    </Region>
  );
}
