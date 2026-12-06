import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { controlEventLabels, dueDateChanged } from "../activity/controlEventLabels";
import { ActivityScopeError, listActivity, policyEventLabels, type ActivityEvent } from "../activity/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

const eventLabels = new Map([
  ...controlEventLabels,
  ...policyEventLabels,
]);

type LoadedActivity = {
  page: number;
  events: ActivityEvent[];
  nextBefore: string | null;
  loadedAt: string;
};

type ActivityState =
  | { kind: "loading" | "error" | "denied" }
  | { kind: "ready"; loaded: LoadedActivity; turning: boolean; pageError: boolean };

type PageState = { page: number; stack: Array<string | null> };

function actorOf(event: ActivityEvent) {
  if (event.actorMemberId !== null) return event.actor ?? event.actorMemberId;
  return event.member ?? event.memberId;
}

function ActionCell({ event }: { event: ActivityEvent }) {
  const label = eventLabels.get(event.kind) ?? "Recorded activity";
  const parts: string[] = [];
  if (event.controlRevision !== null) parts.push(`Revision ${event.controlRevision}`);
  if (event.policyTitle !== null) {
    parts.push(event.policyRevision !== null ? `${event.policyTitle}, revision ${event.policyRevision}` : event.policyTitle);
  }
  if (event.evidenceRequestPrompt !== null) parts.push(event.evidenceRequestPrompt);
  return (
    <VStack gap={0.5}>
      <Text type="body">{label}</Text>
      {parts.length > 0 && <Text type="supporting" color="secondary">{parts.join(" · ")}</Text>}
      {event.kind === dueDateChanged && event.previousDueOn !== null && event.dueOn !== null && (
        <Text type="supporting" color="secondary">
          Due <DateText value={event.previousDueOn} />, now <DateText value={event.dueOn} />
        </Text>
      )}
      {event.dueChangeReason !== null && <WrittenText type="supporting" color="secondary">{event.dueChangeReason}</WrittenText>}
    </VStack>
  );
}

const WIDE_COLUMNS: TableColumn<ActivityEvent>[] = [
  { key: "time", header: "Time", width: proportional(1), renderCell: (event) => <DateText value={event.recordedAt} withTime /> },
  {
    key: "actor",
    header: "Actor",
    width: proportional(1),
    renderCell: (event) => {
      const actor = actorOf(event);
      return <MemberPerson person={typeof actor === "string" ? undefined : actor} />;
    },
  },
  { key: "action", header: "Action", width: proportional(2), renderCell: (event) => <ActionCell event={event} /> },
];

const STACKED_COLUMNS: TableColumn<ActivityEvent>[] = [
  {
    key: "event",
    header: "Activity",
    width: proportional(1),
    renderCell: (event) => {
      const actor = actorOf(event);
      return (
        <VStack gap={1}>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <MemberPerson person={typeof actor === "string" ? undefined : actor} />
            <Text type="supporting" color="secondary"><DateText value={event.recordedAt} withTime /></Text>
          </HStack>
          <ActionCell event={event} />
        </VStack>
      );
    },
  },
];

/** Activity recorded for one control (DESIGN.md pattern 17), read from workspace activity. */
export default function ControlActivity({ access, controlId, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const narrow = useNarrowViewport();
  const [state, setState] = useState<ActivityState>({ kind: "loading" });
  const [paging, setPaging] = useState<PageState>({ page: 1, stack: [null] });
  const [attempt, setAttempt] = useState(0);
  const before = paging.stack[paging.page - 1] ?? null;
  const targetKey = `${sessionScopeKey(access).join("\0")}\0${controlId}`;
  const loadedTarget = useRef<string>(undefined);

  const handleFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && failure.status === 401) {
      onAccessError(failure);
      return true;
    }
    if (failure instanceof ActivityScopeError || (failure instanceof ApiError && (failure.status === 403 || failure.status === 404))) {
      setState({ kind: "denied" });
      return true;
    }
    return false;
  }, [onAccessError]);

  useEffect(() => {
    const controller = new AbortController();
    const sameTarget = loadedTarget.current === targetKey;
    loadedTarget.current = targetKey;
    const requestedPage = paging.page;
    setState((current) => (sameTarget && current.kind === "ready"
      ? { ...current, turning: true, pageError: false }
      : { kind: "loading" }));
    void listActivity(access, before, controller.signal).then(
      ({ events, nextBefore }) => {
        if (controller.signal.aborted) return;
        const matching = events.filter((event) => event.controlId === controlId);
        if (nextBefore !== null) {
          setPaging((current) => {
            if (current.stack[requestedPage] === nextBefore) return current;
            const stack = current.stack.slice(0, requestedPage);
            stack.push(nextBefore);
            return { ...current, stack };
          });
        }
        setState({
          kind: "ready",
          loaded: { page: requestedPage, events: matching, nextBefore, loadedAt: new Date().toISOString() },
          turning: false,
          pageError: false,
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || handleFailure(failure)) return;
        setState((current) => (sameTarget && current.kind === "ready"
          ? { ...current, turning: false, pageError: true }
          : { kind: "error" }));
      },
    );
    return () => controller.abort();
  }, [access, controlId, targetKey, before, paging.page, attempt, handleFailure]);

  function goTo(nextPage: number) {
    setPaging((current) => {
      if (nextPage < 1 || nextPage > current.stack.length) return current;
      return { ...current, page: nextPage };
    });
  }

  return (
    <Region
      title="Activity"
      level={sectionLevel}
      headingId="control-activity-heading"
      actions={<Link href={workspaceHref("activity")} hasUnderline>All workspace activity</Link>}
    >
      {state.kind === "loading" && (
        <VStack gap={2} aria-busy="true">
          <VisuallyHidden role="status">Loading control activity</VisuallyHidden>
          <VStack gap={2} aria-hidden="true">
            {["min(80%, 26rem)", "min(70%, 22rem)", "min(75%, 24rem)"].map((width) => (
              <Skeleton key={width} width={width} height="var(--spacing-4)" radius={1} />
            ))}
          </VStack>
        </VStack>
      )}
      {state.kind === "denied" && (
        <Banner
          status="warning"
          title="Activity is unavailable for your role."
          description="Only operators with workspace activity access can read this log."
        />
      )}
      {state.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load activity."
          endContent={<Button label="Retry" variant="secondary" onClick={() => setAttempt((count) => count + 1)} />}
        />
      )}
      {state.kind === "ready" && (
        <>
          {state.pageError && (
            <Banner
              status="error"
              role="alert"
              title={paging.page > 1 ? "Could not load older activity." : "Could not load activity."}
              description={<>Showing activity loaded at <DateText value={state.loaded.loadedAt} withTime />.</>}
              endContent={
                <Button
                  label="Retry"
                  variant="secondary"
                  isLoading={state.turning}
                  onClick={() => setAttempt((count) => count + 1)}
                />
              }
            />
          )}
          {state.loaded.events.length > 0 ? (
            <Table
              aria-labelledby="control-activity-heading"
              aria-busy={state.turning}
              data={state.loaded.events}
              idKey="id"
              density="compact"
              dividers="rows"
              hasHover
              verticalAlign="middle"
              emptyState={false}
              columns={narrow ? STACKED_COLUMNS : WIDE_COLUMNS}
            />
          ) : (
            <EmptyState
              isCompact
              headingLevel={subsectionLevel}
              title={state.loaded.page > 1 || state.loaded.nextBefore !== null
                ? "No activity for this control on this page"
                : "No activity recorded yet"}
              description={state.loaded.nextBefore !== null
                ? "Older workspace activity pages may contain earlier changes for this control."
                : state.loaded.page > 1
                  ? "Check other workspace activity pages for changes to this control."
                  : "Changes to this control, its evidence and its requests will appear here."}
            />
          )}
          {(paging.page > 1 || state.loaded.nextBefore !== null) && (
            <Pagination
              variant="none"
              label="Control activity pages"
              page={paging.page}
              hasMore={state.pageError ? paging.page < paging.stack.length : state.loaded.nextBefore !== null}
              isDisabled={state.turning}
              onChange={goTo}
            />
          )}
        </>
      )}
    </Region>
  );
}
