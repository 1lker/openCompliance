import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { LoadedAt, metaLine, useHomeRead } from "../home/homeReads";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { bounded } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { Fact } from "../ui/Fact";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { CalendarDate } from "../WorkspaceOverview";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  evidenceRequestHref,
  listOverdueEvidence,
  type OverduePage,
  type OverdueRequest,
  type OverdueScope,
} from "./transport";

const HEADING_ID = "overdue-evidence-heading";
const PENDING_ROWS = [0, 1];

function requestKey(item: OverdueRequest) {
  return `${item.controlId}:${item.id}`;
}

export default function OverdueEvidenceRequests({
  access,
  onAccessChange,
  refreshKey,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  /** Changes when a request may have been answered elsewhere on the screen; the list is read again, keeping the current one meanwhile. */
  refreshKey?: number;
}) {
  const narrow = useIsNarrow();
  const [scope, setScope] = useState<OverdueScope>("mine");
  const [page, setPage] = useState<OverduePage>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  /** What the failed read was for: the list itself, the next page of it, or a refresh that kept the list on screen. */
  const [failed, setFailed] = useState<"list" | "next page" | "refresh">("list");
  const [loadedAt, setLoadedAt] = useState<string>();
  const pending = useRef<AbortController | null>(null);
  const loadMore = useRef<HTMLButtonElement>(null);
  const requestLinks = useRef(new Map<string, HTMLAnchorElement | HTMLButtonElement>());
  const pendingFocus = useRef<{ scope: OverdueScope; trigger: HTMLButtonElement; next?: string } | undefined>(
    undefined,
  );
  const shown = page?.scope === scope ? page : undefined;

  const load = useCallback(
    (previous?: OverduePage, trigger?: HTMLButtonElement | null, keepShown = false) => {
      pending.current?.abort();
      const controller = new AbortController();
      pending.current = controller;
      const signal = controller.signal;
      setStatus("loading");
      if (!previous && !keepShown) setPage(undefined);
      const purpose = previous ? "next page" : keepShown ? "refresh" : "list";

      async function read() {
        const pageSignal = bounded(signal);
        const next = await listOverdueEvidence(access, scope, previous?.nextAfter ?? null, pageSignal);
        if (!previous) return next;
        const loaded = previous.requests.length + next.requests.length;
        if (
          next.asOf !== previous.asOf ||
          next.totalOverdue !== previous.totalOverdue ||
          (next.nextAfter ? loaded >= next.totalOverdue : loaded !== next.totalOverdue)
        ) {
          return listOverdueEvidence(access, scope, null, pageSignal);
        }
        return { ...next, requests: [...previous.requests, ...next.requests] };
      }

      void read()
        .then(
          (next) => {
            if (signal.aborted) return;
            if (previous && trigger && document.activeElement === trigger && next.nextAfter === null) {
              const known = new Set(previous.requests.map(requestKey));
              const firstNew = next.requests.find((item) => !known.has(requestKey(item)));
              pendingFocus.current = { scope, trigger, next: firstNew && requestKey(firstNew) };
            }
            setPage(next);
            setLoadedAt(new Date().toISOString());
            setStatus("ready");
          },
          (failure: unknown) => {
            if (signal.aborted) return;
            if (
              failure instanceof ControlScopeError ||
              (failure instanceof ApiError && [401, 403, 404].includes(failure.status))
            ) {
              setPage(undefined);
              setStatus("unavailable");
              if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
                onAccessChange(failure);
              }
            } else {
              setFailed(purpose);
              setStatus("error");
            }
          },
        )
        .finally(() => {
          if (pending.current === controller) pending.current = null;
        });
    },
    [access, onAccessChange, scope],
  );

  useLayoutEffect(() => {
    load();
    return () => pending.current?.abort();
  }, [load]);

  const refreshed = useRef(refreshKey);
  useLayoutEffect(() => {
    if (refreshed.current === refreshKey) return;
    refreshed.current = refreshKey;
    load(undefined, undefined, true);
  }, [load, refreshKey]);

  useLayoutEffect(() => {
    const move = pendingFocus.current;
    pendingFocus.current = undefined;
    if (!move || move.scope !== scope || shown?.nextAfter !== null) return;
    if (document.activeElement !== document.body && document.activeElement !== move.trigger) return;
    (move.next ? requestLinks.current.get(move.next) ?? document.getElementById(HEADING_ID) : document.getElementById(HEADING_ID))?.focus();
  }, [scope, shown]);

  // A failed read is the page's one banner; Retry reads again what failed: the next page, the first page behind the list on screen, or the list.
  const failedRead = status === "error";
  const retryRead = useCallback(
    () => load(failed === "next page" ? shown : undefined, undefined, failed === "refresh" && Boolean(shown)),
    [failed, load, shown],
  );
  useHomeRead("overdue", { failed: failedRead, hasResult: Boolean(shown), retry: retryRead });

  const loadMoreButton = shown?.nextAfter && status !== "error" ? (
    <Button
      label="Load more overdue requests"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      ref={loadMore}
      isLoading={status === "loading"}
      onClick={() => load(shown, loadMore.current)}
    />
  ) : undefined;

  return (
    <Region
      title="Overdue evidence requests"
      headingId={HEADING_ID}
      isFocusTarget
      meta={shown && metaLine([
        <>{shown.totalOverdue} overdue · As of <CalendarDate value={shown.asOf} /> (UTC)</>,
        failedRead && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={
        <>
          <SegmentedControl label="Overdue requests to show" value={scope} onChange={(value) => setScope(value as OverdueScope)}>
            <SegmentedControlItem value="mine" label="Assigned to me" />
            <SegmentedControlItem value="all" label="All overdue" />
          </SegmentedControl>
          {!narrow && loadMoreButton}
        </>
      }
    >
      {narrow && loadMoreButton && <VStack gap={2}>{loadMoreButton}</VStack>}
      {status === "loading" && !shown && (
        <VStack gap={2} aria-busy="true" aria-label="Loading overdue evidence requests">
          {PENDING_ROWS.map((row) => <Skeleton key={row} height="var(--spacing-10)" radius={1} />)}
        </VStack>
      )}
      {status === "unavailable" && (
        <Banner
          role="alert"
          status="warning"
          title={<Heading level={3}>Overdue evidence requests unavailable</Heading>}
        />
      )}
      {failedRead && !shown && <Text type="body" color="secondary">Not available</Text>}
      {shown &&
        (shown.requests.length ? (
          <Panel layout="flush" className="overview-panel-list">
            <List aria-label="Overdue requests" hasDividers>
              {shown.requests.map((item) => (
                <ListItem
                  key={requestKey(item)}
                  label={
                    <Link
                      href={evidenceRequestHref(item.controlId, item.id)}
                      hasUnderline
                      className="overview-prewrap-link"
                      ref={(element) => {
                        if (element) requestLinks.current.set(requestKey(item), element);
                        else requestLinks.current.delete(requestKey(item));
                      }}
                    >
                      {item.prompt}
                    </Link>
                  }
                  description={
                    <VStack gap={1}>
                      <Text type="supporting" color="secondary" className="oc-facts-line">
                        <Fact>{item.controlTitle}</Fact>
                        <Fact>Revision {item.controlRevision}</Fact>
                      </Text>
                      <Text as="span" color="secondary" className="oc-facts-line">
                        <Fact>
                          <DueText date={item.dueOn} state="overdue" asOf={shown.asOf} />
                        </Fact>
                        <Fact>
                          <MemberPerson
                            person={item.assignee}
                            operator={item.assigneeActive}
                            secondary="Assignee"
                            inline
                          />
                        </Fact>
                      </Text>
                    </VStack>
                  }
                />
              ))}
            </List>
          </Panel>
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title="Nothing overdue"
            description={
              scope === "mine"
                ? "No overdue evidence requests assigned to you. Switch to All overdue to check others, or request evidence from Controls."
                : "No overdue evidence requests in this workspace. Request evidence from Controls when you need a new record."
            }
            actions={
              !lacksViewCapability(access, "controls") ? (
                <Link href={workspaceHref("controls")} hasUnderline>
                  Open Controls
                </Link>
              ) : undefined
            }
          />
        ))}
    </Region>
  );
}
