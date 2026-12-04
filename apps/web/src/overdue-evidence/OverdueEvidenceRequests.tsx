import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { OverdueSnapshot } from "../overview-workflow/workflowState";
import { bounded } from "../program-scope/useScopeRecords";
import { personInSentence } from "../program-scope/ScopeRecords";
import { Panel } from "../ui/Panel";
import { FORMER_OPERATOR_LABEL } from "../ui/Person";
import { CalendarDate } from "../WorkspaceOverview";
import {
  evidenceRequestHref,
  listOverdueEvidence,
  type OverduePage,
  type OverdueRequest,
  type OverdueScope,
} from "./transport";

function requestKey(item: OverdueRequest) {
  return `${item.controlId}:${item.id}`;
}

export default function OverdueEvidenceRequests({
  access,
  onAccessChange,
  onSnapshot,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onSnapshot?: (snapshot: OverdueSnapshot) => void;
}) {
  const [scope, setScope] = useState<OverdueScope>("mine");
  const [page, setPage] = useState<OverduePage>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  const pending = useRef<AbortController | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const loadMore = useRef<HTMLButtonElement>(null);
  const requestLinks = useRef(new Map<string, HTMLAnchorElement | HTMLButtonElement>());
  const pendingFocus = useRef<{ scope: OverdueScope; trigger: HTMLButtonElement; next?: string } | undefined>(
    undefined,
  );
  const shown = page?.scope === scope ? page : undefined;

  const load = useCallback(
    (previous?: OverduePage, trigger?: HTMLButtonElement | null) => {
      pending.current?.abort();
      const controller = new AbortController();
      pending.current = controller;
      const signal = controller.signal;
      setStatus("loading");
      if (!previous) setPage(undefined);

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

  useLayoutEffect(() => {
    const move = pendingFocus.current;
    pendingFocus.current = undefined;
    if (!move || move.scope !== scope || shown?.nextAfter !== null) return;
    if (document.activeElement !== document.body && document.activeElement !== move.trigger) return;
    (move.next ? requestLinks.current.get(move.next) ?? heading.current : heading.current)?.focus();
  }, [scope, shown]);

  useEffect(() => {
    if (!onSnapshot) return;
    if (status === "unavailable") {
      onSnapshot({ phase: "unavailable" });
      return;
    }
    if (status === "error" && !shown) {
      onSnapshot({ phase: "error" });
      return;
    }
    if (shown) {
      const first = shown.requests[0];
      onSnapshot({
        phase: "ready",
        scope: shown.scope,
        totalOverdue: shown.totalOverdue,
        firstRequestHref: first ? evidenceRequestHref(first.controlId, first.id) : undefined,
      });
      return;
    }
    onSnapshot({ phase: "loading" });
  }, [onSnapshot, shown, status]);

  return (
    <VStack
      as="section"
      aria-labelledby="overdue-evidence-heading"
      gap={2}
      className="overview-workflow-section"
    >
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
        <Heading level={2} id="overdue-evidence-heading" ref={heading} tabIndex={-1}>
          Overdue evidence requests
        </Heading>
        <HStack gap={1.5} wrap="wrap" vAlign="center">
          <Button
            label="Assigned to me"
            size="sm"
            aria-pressed={scope === "mine"}
            variant={scope === "mine" ? "secondary" : "ghost"}
            onClick={() => setScope("mine")}
          />
          <Button
            label="All overdue"
            size="sm"
            aria-pressed={scope === "all"}
            variant={scope === "all" ? "secondary" : "ghost"}
            onClick={() => setScope("all")}
          />
        </HStack>
      </HStack>

      {shown && (
        <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
          {shown.totalOverdue} overdue · As of <CalendarDate value={shown.asOf} /> (UTC)
        </Text>
      )}
      {status === "loading" && !shown && <Spinner label="Loading overdue evidence requests" />}
      {status === "unavailable" && (
        <Banner role="alert" status="warning" title="Overdue evidence requests are unavailable." />
      )}
      {status === "error" && (
        <Banner
          role="alert"
          status="error"
          title={shown ? "Could not load more overdue requests." : "Could not load overdue evidence requests."}
          endContent={
            <Button label="Retry loading overdue requests" variant="secondary" onClick={() => load(shown)} />
          }
        />
      )}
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
                    <VStack gap={0.5}>
                      <Text type="supporting" color="secondary">
                        {item.controlTitle} · Revision {item.controlRevision} · Due{" "}
                        <CalendarDate value={item.dueOn} /> (UTC)
                      </Text>
                      <Text type="supporting" color="secondary">
                        Assignee <bdi>{item.assignee ? personInSentence(item.assignee, item.assigneeActive) : item.assigneeMemberId}</bdi>
                        {item.assignee || item.assigneeActive ? "" : ` (${FORMER_OPERATOR_LABEL.toLowerCase()})`}
                      </Text>
                    </VStack>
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
      {shown?.nextAfter && status !== "error" && (
        <VStack hAlign="start">
          <Button
            label="Load more overdue requests"
            variant="secondary"
            size="sm"
            ref={loadMore}
            isLoading={status === "loading"}
            onClick={() => load(shown, loadMore.current)}
          />
        </VStack>
      )}
    </VStack>
  );
}
