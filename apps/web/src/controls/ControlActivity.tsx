import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { controlEventLabels, dueDateChanged } from "../activity/controlEventLabels";
import { DEFAULT_ACTIVITY_FILTERS } from "../activity/filters";
import { ActivityScopeError, listActivity, policyEventLabels, type ActivityEvent } from "../activity/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { InlineFacts, InlineRow, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

const eventLabels = new Map([
  ...controlEventLabels,
  ...policyEventLabels,
  ["control_evidence_attached", "Evidence linked"],
  ["control_manual_evidence_recorded", "Manual evidence recorded"],
  ["control_evidence_requested", "Evidence requested"],
  ["control_evidence_submitted", "Evidence submitted"],
  ["control_evidence_submission_reviewed", "Evidence submission reviewed"],
  ["framework_requirement_mapped", "Framework requirement mapped"],
  ["framework_requirement_unmapped", "Framework requirement unmapped"],
  ["control_scope_unlinked", "Scope assignment removed"],
  ["policy_control_linked", "Policy linked"],
  ["policy_control_unlinked", "Policy unlinked"],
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
    <TightStack>
      <Text>{label}</Text>
      {parts.length > 0 && <InlineFacts items={parts} />}
      {event.kind === dueDateChanged && event.previousDueOn !== null && event.dueOn !== null && (
        <Text type="supporting" color="secondary">
          Due <DateText value={event.previousDueOn} />, now <DateText value={event.dueOn} />
        </Text>
      )}
      {event.dueChangeReason !== null && <WrittenText type="supporting" color="secondary">{event.dueChangeReason}</WrittenText>}
    </TightStack>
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
    header: "Events",
    width: proportional(1),
    renderCell: (event) => {
      const actor = actorOf(event);
      return (
        <TightStack>
          <InlineRow>
            <MemberPerson person={typeof actor === "string" ? undefined : actor} />
            <Text type="supporting" color="secondary"><DateText value={event.recordedAt} withTime /></Text>
          </InlineRow>
          <ActionCell event={event} />
        </TightStack>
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
    void listActivity(access, before, controller.signal, {
      ...DEFAULT_ACTIVITY_FILTERS,
      recordType: "control",
      recordId: controlId,
    }).then(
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
      actions={(
        <Button
          label="All workspace activity"
          variant="ghost"
          href={workspaceHref("activity", new URLSearchParams({ recordType: "control", recordId: controlId }))}
        />
      )}
    >
      {state.kind === "loading" && (
        <RegionSkeleton label="Loading control activity" rows={3} />
      )}
      {state.kind === "denied" && (
        <PageFailure
          kind="denied"
          announcement="status"
          title="Activity is unavailable for your role."
          description="Only operators with workspace activity access can read this log."
        />
      )}
      {state.kind === "error" && (
        <PageFailure
          kind="load"
          title="Could not load activity."
          onRetry={() => setAttempt((count) => count + 1)}
        />
      )}
      {state.kind === "ready" && (
        <>
          {state.pageError && (
            <PageFailure
              kind="load"
              title={paging.page > 1 ? "Could not load older activity." : "Could not load activity."}
              description={<>Showing activity loaded at <DateText value={state.loaded.loadedAt} withTime />.</>}
              isRetrying={state.turning}
              onRetry={() => setAttempt((count) => count + 1)}
            />
          )}
          {state.loaded.events.length > 0 ? (
            <RegisterTable
              kind="log"
              aria-labelledby="control-activity-heading"
              aria-busy={state.turning}
              data={state.loaded.events}
              idKey="id"
              emptyState={false}
              columns={WIDE_COLUMNS}
              narrowColumns={STACKED_COLUMNS}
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
