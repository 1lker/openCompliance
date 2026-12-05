import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, useEffect, useMemo, useState } from "react";
import { useIsNarrow } from "./my-work/useIsNarrow";
import { DateText } from "./ui/DateText";
import { LifecycleText } from "./ui/status/LifecycleText";
import { WorkspacePending } from "./WorkspaceFeedback";

const refreshInterval = 45_000;
const staleAfter = 15 * 60_000;
const requestTimeout = 10_000;

const statusLabels = {
  planned: "Planned",
  in_progress: "In progress",
  in_review: "In review",
  done: "Done",
} as const;

type RoadmapItem = {
  id: string;
  title: string;
  description: string;
  status: keyof typeof statusLabels;
  pullRequest?: number;
  relatedPullRequests?: number[];
};

type Milestone = Pick<RoadmapItem, "id" | "title" | "description"> & {
  items: RoadmapItem[];
};
type Catalog = { repository?: string; milestones: Milestone[] };

const checkLabels = {
  passing: "Checks passing",
  failing: "Checks failing",
  pending: "Checks pending",
  none: "No checks",
} as const;

const pullRequestLabels = { OPEN: "Open", MERGED: "Merged", CLOSED: "Closed" } as const;

type PullRequest = {
  state: "OPEN" | "MERGED" | "CLOSED";
  draft: boolean;
  url: string;
  checks: keyof typeof checkLabels;
};

type Snapshot = { syncedAt: string; pullRequests: Record<string, PullRequest> };
type SyncState = { phase: "plan" | "checking" | "available" | "unavailable"; snapshot?: Snapshot };
type CatalogState =
  | { phase: "loading" }
  | { phase: "error" }
  | { phase: "ready"; catalog: Catalog };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasCatalogFields(value: Record<string, unknown>) {
  return typeof value.id === "string"
    && typeof value.title === "string"
    && typeof value.description === "string";
}

function isPullRequestNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 2_147_483_647;
}

function itemPullRequests(item: RoadmapItem): number[] {
  const related = item.relatedPullRequests ?? [];
  return [...new Set(item.pullRequest === undefined ? related : [item.pullRequest, ...related])];
}

function isItem(value: unknown): value is RoadmapItem {
  return isRecord(value)
    && hasCatalogFields(value)
    && typeof value.status === "string"
    && Object.hasOwn(statusLabels, value.status)
    && (value.pullRequest === undefined || isPullRequestNumber(value.pullRequest))
    && (value.relatedPullRequests === undefined
      || (Array.isArray(value.relatedPullRequests) && value.relatedPullRequests.every(isPullRequestNumber)));
}

function isMilestone(value: unknown): value is Milestone {
  return isRecord(value) && hasCatalogFields(value) && Array.isArray(value.items)
    && value.items.every(isItem);
}

function isCatalog(value: unknown): value is Catalog {
  return isRecord(value) && Array.isArray(value.milestones) && value.milestones.every(isMilestone)
    && (value.repository === undefined
      || (typeof value.repository === "string" && /^[\w.-]+\/[\w.-]+$/.test(value.repository)));
}

function isPullRequest(value: unknown, number: string, repository?: string): value is PullRequest {
  if (!isRecord(value)
    || (value.state !== "OPEN" && value.state !== "MERGED" && value.state !== "CLOSED")
    || typeof value.draft !== "boolean"
    || typeof value.checks !== "string"
    || !Object.hasOwn(checkLabels, value.checks)
    || typeof value.url !== "string") return false;

  const match = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/pull\/(\d+)$/.exec(value.url);
  return match?.[2] === number
    && (repository === undefined || match[1]?.toLowerCase() === repository.toLowerCase());
}

function trackedSnapshot(
  value: unknown,
  repository: string | undefined,
  trackedPullRequests: ReadonlySet<string>,
): Snapshot | undefined {
  if (!isRecord(value) || typeof value.syncedAt !== "string" || !isRecord(value.pullRequests)) {
    return;
  }
  const time = Date.parse(value.syncedAt);
  if (!Number.isFinite(time) || time > Date.now() + 60_000) return;

  const entries = Object.entries(value.pullRequests).filter(
    (entry): entry is [string, PullRequest] => {
      const [number, pr] = entry;
      return trackedPullRequests.has(number) && isPullRequest(pr, number, repository);
    },
  );
  if (entries.length) {
    return { syncedAt: value.syncedAt, pullRequests: Object.fromEntries(entries) };
  }
}

class HtmlFallbackError extends Error {
  constructor() {
    super("Expected JSON response, received HTML");
    this.name = "HtmlFallbackError";
  }
}

function pullRequestHref(repository: string, number: number): string {
  return `https://github.com/${repository}/pull/${number}`;
}

async function readJson(path: string, signal: AbortSignal): Promise<unknown> {
  const response = await fetch(path, {
    cache: "no-store",
    signal: AbortSignal.any([signal, AbortSignal.timeout(requestTimeout)]),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const contentType = response.headers.get("content-type") ?? "";
  if (/\b(?:text\/html|application\/xhtml\+xml)\b/i.test(contentType)) {
    throw new HtmlFallbackError();
  }
  const text = await response.text();
  if (text.trimStart().startsWith("<")) {
    throw new HtmlFallbackError();
  }
  return JSON.parse(text) as unknown;
}

function useSnapshot(repository: string | undefined, trackedPullRequests: ReadonlySet<string>) {
  const [sync, setSync] = useState<SyncState>({
    phase: trackedPullRequests.size ? "checking" : "plan",
  });

  useEffect(() => {
    if (!trackedPullRequests.size) return;

    const controller = new AbortController();
    let timer: number | undefined;
    let stopped = false;
    let inFlight = false;

    function clearTimer() {
      window.clearTimeout(timer);
      timer = undefined;
    }

    function schedule() {
      clearTimer();
      if (controller.signal.aborted || stopped || document.hidden) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        void refresh();
      }, refreshInterval);
    }

    async function refresh() {
      if (controller.signal.aborted || stopped || inFlight || document.hidden) return;
      clearTimer();
      inFlight = true;
      try {
        const value = await readJson("/roadmap-live/progress.json", controller.signal);
        const snapshot = trackedSnapshot(value, repository, trackedPullRequests);
        if (!snapshot) throw new Error("GitHub snapshot has no usable tracked pull requests");
        if (!controller.signal.aborted) {
          setSync((previous) => {
            const last = previous.snapshot;
            if (last && (Date.parse(last.syncedAt) > Date.parse(snapshot.syncedAt)
              || Object.keys(last.pullRequests).some((number) => !Object.hasOwn(snapshot.pullRequests, number)))) {
              return { ...previous, phase: "unavailable" };
            }
            return { phase: "available", snapshot };
          });
        }
      } catch (error) {
        if (error instanceof HtmlFallbackError) {
          stopped = true;
        }
        if (!controller.signal.aborted) {
          setSync((previous) => ({ ...previous, phase: "unavailable" }));
        }
      } finally {
        inFlight = false;
        schedule();
      }
    }

    function onVisibilityChange() {
      if (document.hidden) {
        clearTimer();
        return;
      }
      if (!stopped) {
        void refresh();
      }
    }

    document.addEventListener("visibilitychange", onVisibilityChange);
    if (!document.hidden) {
      void refresh();
    }
    return () => {
      controller.abort();
      clearTimer();
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [repository, trackedPullRequests]);

  return sync;
}

function freshnessLabel(sync: SyncState, hasFullCoverage: boolean) {
  if (sync.phase === "plan") return "Showing the bundled roadmap plan.";
  if (!sync.snapshot) {
    return sync.phase === "checking"
      ? "Checking GitHub status. Showing the roadmap plan."
      : "GitHub status unavailable. Showing the roadmap plan.";
  }
  if (sync.phase === "unavailable") {
    return "GitHub status unavailable. Showing the last successful snapshot.";
  }
  if (Date.now() - Date.parse(sync.snapshot.syncedAt) > staleAfter) {
    return "GitHub status is stale. Showing the last successful snapshot.";
  }
  return hasFullCoverage ? "GitHub status is current." : null;
}

function PullRequestLink({ href, number }: { href: string; number: number }) {
  return (
    <Link
      href={href}
      type="supporting"
      target="_blank"
      rel="noopener noreferrer"
      hasUnderline
    >
      PR #{number}
    </Link>
  );
}

function RoadmapPlan({ milestones, repository }: Catalog) {
  const narrow = useIsNarrow();
  const trackedPullRequests = useMemo(() => {
    const numbers = new Set<string>();
    for (const milestone of milestones) {
      for (const item of milestone.items) {
        for (const number of itemPullRequests(item)) numbers.add(String(number));
      }
    }
    return numbers;
  }, [milestones]);
  const sync = useSnapshot(repository, trackedPullRequests);
  const covered = sync.snapshot ? Object.keys(sync.snapshot.pullRequests).length : 0;
  const freshness = freshnessLabel(sync, covered === trackedPullRequests.size);
  const progress = milestones.map((milestone) => ({
    ...milestone,
    done: milestone.items.filter(({ status }) => status === "done").length,
  }));
  const total = progress.reduce((sum, milestone) => sum + milestone.items.length, 0);
  const done = progress.reduce((sum, milestone) => sum + milestone.done, 0);

  if (total === 0) {
    return <EmptyState title="No roadmap items" headingLevel={2} />;
  }

  return (
    <VStack gap={6} className="roadmap-content">
      <VStack gap={2} role="status">
        {freshness && <Text as="p">{freshness}</Text>}
        {covered > 0 && covered < trackedPullRequests.size && (
          <Text as="p">GitHub status covers {covered} of {trackedPullRequests.size} tracked pull requests.</Text>
        )}
        {sync.snapshot && (
          <Text as="p" type="supporting" color="secondary">
            Last successful GitHub sync{" "}
            <DateText value={sync.snapshot.syncedAt} withTime />
          </Text>
        )}
        {sync.snapshot && (
          <Text as="p" type="supporting" color="secondary">
            Completion counts verified roadmap items.
          </Text>
        )}
      </VStack>

      <ProgressBar
        label="Roadmap completion"
        value={done}
        max={total}
        hasValueLabel
        formatValueLabel={(count, maximum) => `${count} of ${maximum} complete`}
      />

      {progress.map((milestone, index) => {
        const headingId = `roadmap-milestone-${index}`;
        return (
          <VStack as="section" key={milestone.id} aria-labelledby={headingId} gap={2}>
            <Divider />
            <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
              <Heading level={2} id={headingId}>{milestone.title}</Heading>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {milestone.done} of {milestone.items.length} complete
              </Text>
            </HStack>
            <Text as="p" color="secondary">{milestone.description}</Text>
            <List density="compact" hasDividers edge="flush">
              {milestone.items.map((item) => {
                const numbers = itemPullRequests(item);
                const livePullRequests = numbers.flatMap((number) => {
                  const pr = sync.snapshot?.pullRequests[number];
                  return pr ? [{ number, pr }] : [];
                });
                const fallbackPullRequests = repository
                  ? numbers.filter((number) => !sync.snapshot?.pullRequests[number])
                  : [];

                return (
                  <ListItem
                    key={item.id}
                    align="start"
                    label={<Text type="label" weight="semibold">{item.title}</Text>}
                    description={
                      <VStack as="span" gap={1}>
                        {narrow && <LifecycleText kind="roadmap" state={item.status} />}
                        <Text color="secondary">{item.description}</Text>
                        {livePullRequests.map(({ number, pr }) => (
                          <Text key={number} type="supporting" color="secondary">
                            <PullRequestLink href={pr.url} number={number} />
                            {" · "}
                            <Text type="supporting" color="secondary">
                              {pr.state === "OPEN" && pr.draft ? "Draft" : pullRequestLabels[pr.state]}
                            </Text>
                            {pr.state === "OPEN" && <> · {checkLabels[pr.checks]}</>}
                          </Text>
                        ))}
                        {repository && fallbackPullRequests.length > 0 && (
                          <Text type="supporting" color="secondary">
                            {fallbackPullRequests.map((number, linkIndex) => (
                              <Fragment key={number}>
                                {linkIndex > 0 && " · "}
                                <PullRequestLink href={pullRequestHref(repository, number)} number={number} />
                              </Fragment>
                            ))}
                          </Text>
                        )}
                      </VStack>
                    }
                    endContent={narrow ? undefined : <LifecycleText kind="roadmap" state={item.status} />}
                  />
                );
              })}
            </List>
          </VStack>
        );
      })}
    </VStack>
  );
}

export default function Roadmap() {
  const [catalog, setCatalog] = useState<CatalogState>({ phase: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    async function load() {
      try {
        const result = await readJson("/roadmap.json", controller.signal);
        if (!isCatalog(result)) throw new Error("Invalid roadmap catalog");
        if (!controller.signal.aborted) {
          setCatalog({ phase: "ready", catalog: result });
        }
      } catch {
        if (!controller.signal.aborted) setCatalog({ phase: "error" });
      }
    }

    void load();
    return () => controller.abort();
  }, [attempt]);

  if (catalog.phase === "loading") {
    return <WorkspacePending view="roadmap" />;
  }
  if (catalog.phase === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load roadmap</Heading>}
        description="The roadmap could not be retrieved. Try again."
        endContent={
          <Button label="Retry" onClick={() => {
            setCatalog({ phase: "loading" });
            setAttempt((value) => value + 1);
          }} />
        }
      />
    );
  }
  return <RoadmapPlan {...catalog.catalog} />;
}
