import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { FORMER_OPERATOR_LABEL } from "../ui/Person";
import { CalendarDate } from "../WorkspaceOverview";
import {
  evidenceRequestHref,
  listOverdueEvidence,
  type OverduePage,
  type OverdueRequest,
  type OverdueScope,
} from "./transport";

const HEADING_ID = "overdue-evidence-heading";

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

  return (
    <Region
      title="Overdue evidence requests"
      headingId={HEADING_ID}
      isFocusTarget
      meta={shown && <>{shown.totalOverdue} overdue · As of <CalendarDate value={shown.asOf} /> (UTC)</>}
      actions={
        <>
          <SegmentedControl label="Overdue requests to show" value={scope} onChange={(value) => setScope(value as OverdueScope)}>
            <SegmentedControlItem value="mine" label="Assigned to me" />
            <SegmentedControlItem value="all" label="All overdue" />
          </SegmentedControl>
          {shown?.nextAfter && status !== "error" && (
            <Button
              label="Load more overdue requests"
              variant="secondary"
              ref={loadMore}
              isLoading={status === "loading"}
              onClick={() => load(shown, loadMore.current)}
            />
          )}
        </>
      }
    >
      {status === "loading" && !shown && (
        <Skeleton height="var(--spacing-10)" aria-busy="true" aria-label="Loading overdue evidence requests" />
      )}
      {status === "unavailable" && (
        <Banner role="alert" status="warning" title="Overdue evidence requests are unavailable." />
      )}
      {status === "error" && (failed === "refresh" && shown && loadedAt ? (
        <Banner
          role="status"
          status="warning"
          title="Overdue evidence requests could not be refreshed"
          description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
          endContent={
            <Button label="Retry loading overdue requests" variant="secondary" onClick={() => load(undefined, undefined, true)} />
          }
        />
      ) : (
        <Banner
          role="alert"
          status="error"
          title={failed === "next page" ? "Could not load more overdue requests." : "Could not load overdue evidence requests."}
          endContent={
            <Button label="Retry loading overdue requests" variant="secondary" onClick={() => load(failed === "next page" ? shown : undefined)} />
          }
        />
      ))}
      {shown &&
        (shown.requests.length ? (
          <Panel layout="flush" className="overview-panel-list">
            <List aria-label="Overdue requests" density="compact" hasDividers>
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
                    <Text type="supporting" color="secondary">
                      {item.controlTitle} · Revision {item.controlRevision} · Due{" "}
                      <CalendarDate value={item.dueOn} /> (UTC) ·{" "}
                      <bdi>{personInSentence(item.assignee ?? item.assigneeMemberId, item.assigneeActive)}</bdi>
                      {item.assignee || item.assigneeActive ? "" : ` (${FORMER_OPERATOR_LABEL.toLowerCase()})`}, assignee
                    </Text>
                  }
                />
              ))}
            </List>
          </Panel>
        ) : (
          <Panel>
            <Text as="p" color="secondary">
              {scope === "mine"
                ? "No overdue evidence requests assigned to you."
                : "No overdue evidence requests in this workspace."}
            </Text>
          </Panel>
        ))}
    </Region>
  );
}
