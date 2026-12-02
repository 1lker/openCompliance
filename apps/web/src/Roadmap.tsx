import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useState } from "react";

const refreshInterval = 45_000;
const staleAfter = 15 * 60_000;
const requestTimeout = 10_000;

const statusLabels = {
  planned: "Planned",
  in_progress: "In progress",
  in_review: "In review",
  done: "Done",
  closed: "Closed",
} as const;
type Status = keyof typeof statusLabels;

type RoadmapItem = {
  id: string;
  title: string;
  description: string;
  status: Exclude<Status, "closed">;
  pullRequest?: number;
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

const syncDate = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "medium",
  timeStyle: "long",
  timeZone: "UTC",
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasCatalogFields(value: Record<string, unknown>) {
  return typeof value.id === "string"
    && typeof value.title === "string"
    && typeof value.description === "string";
}

function isItem(value: unknown): value is RoadmapItem {
  return isRecord(value)
    && hasCatalogFields(value)
    && typeof value.status === "string"
    && value.status !== "closed"
    && Object.hasOwn(statusLabels, value.status)
    && (value.pullRequest === undefined
      || (typeof value.pullRequest === "number"
        && Number.isSafeInteger(value.pullRequest)
        && value.pullRequest > 0));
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

async function readJson(path: string, signal: AbortSignal): Promise<unknown> {
  const response = await fetch(path, {
    cache: "no-store",
    signal: AbortSignal.any([signal, AbortSignal.timeout(requestTimeout)]),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json() as Promise<unknown>;
}

function useSnapshot(repository: string | undefined, trackedPullRequests: ReadonlySet<string>) {
  const [sync, setSync] = useState<SyncState>({
    phase: trackedPullRequests.size ? "checking" : "plan",
  });

  useEffect(() => {
    if (!trackedPullRequests.size) return;

    const controller = new AbortController();
    let timer: number | undefined;

    async function refresh() {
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
      } catch {
        if (!controller.signal.aborted) {
          setSync((previous) => ({ ...previous, phase: "unavailable" }));
        }
      } finally {
        if (!controller.signal.aborted) {
          timer = window.setTimeout(() => void refresh(), refreshInterval);
        }
      }
    }

    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [repository, trackedPullRequests]);

  return sync;
}

function freshnessLabel(sync: SyncState) {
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
  return "GitHub status is current.";
}

function statusFor(item: RoadmapItem, pr: PullRequest | undefined): Status {
  if (!pr) return item.status;
  if (pr.state === "MERGED") return "done";
  if (pr.state === "CLOSED") return "closed";
  return pr.draft && item.status !== "in_review" ? "in_progress" : "in_review";
}

function RoadmapPlan({ milestones, repository }: Catalog) {
  const trackedPullRequests = useMemo(() => {
    const numbers = new Set<string>();
    for (const milestone of milestones) {
      for (const item of milestone.items) {
        if (item.pullRequest !== undefined) numbers.add(String(item.pullRequest));
      }
    }
    return numbers;
  }, [milestones]);
  const sync = useSnapshot(repository, trackedPullRequests);
  const progress = milestones.map((milestone) => {
    const items = milestone.items.map((item) => {
      const pr = item.pullRequest === undefined
        ? undefined
        : sync.snapshot?.pullRequests[item.pullRequest];
      return { item, pr, status: statusFor(item, pr) };
    });
    const done = items.filter(({ status }) => status === "done").length;
    return { ...milestone, items, done };
  });
  const total = progress.reduce((sum, milestone) => sum + milestone.items.length, 0);
  const done = progress.reduce((sum, milestone) => sum + milestone.done, 0);

  if (total === 0) {
    return <EmptyState title="No roadmap items" headingLevel={2} />;
  }

  return (
    <VStack gap={6} className="roadmap-content">
      <VStack gap={2} role="status">
        <Text as="p">{freshnessLabel(sync)}</Text>
        {sync.snapshot && (
          <Text as="p" type="supporting" color="secondary">
            Last successful GitHub sync{" "}
            <time dateTime={sync.snapshot.syncedAt}>{syncDate.format(new Date(sync.snapshot.syncedAt))}</time>
          </Text>
        )}
        {sync.snapshot && progress.some(({ items }) => items.some(({ pr }) => !pr)) && (
          <Text as="p" type="supporting" color="secondary">
            Items without a GitHub update use the roadmap plan.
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
              <Text type="supporting" color="secondary">
                {milestone.done} of {milestone.items.length} complete
              </Text>
            </HStack>
            <Text as="p" color="secondary">{milestone.description}</Text>
            <List density="compact" hasDividers edge="flush">
              {milestone.items.map(({ item, pr, status }) => (
                <ListItem
                  key={item.id}
                  label={<Text type="label" weight="semibold">{item.title}</Text>}
                  description={
                    <VStack as="span" gap={1}>
                      <Text color="secondary">{item.description}</Text>
                      {pr && (
                        <Text type="supporting">
                          <Link href={pr.url} hasUnderline>PR #{item.pullRequest}</Link>
                          {pr.state === "OPEN" && (
                            <> · {pr.draft && "Draft · "}{checkLabels[pr.checks]}</>
                          )}
                        </Text>
                      )}
                    </VStack>
                  }
                  endContent={<Badge label={statusLabels[status]} />}
                />
              ))}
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
    return (
      <HStack justify="center" paddingBlock={8}>
        <Spinner label="Loading roadmap" />
      </HStack>
    );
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
