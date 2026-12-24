import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { LinkedEvidenceSource } from "../activity/ActivityRecordCell";
import { controlEventLabels, controlEvidenceConfirmed, controlEvidenceRemoved, dueDateChanged } from "../activity/controlEventLabels";
import { actionLabel, controlReviewOutcomeText, linkedEvidenceText } from "../activity/eventLabels";
import { DEFAULT_ACTIVITY_FILTERS } from "../activity/filters";
import { ActivityScopeError, listActivity, policyEventLabels, type ActivityEvent } from "../activity/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineFacts, InlineRow, PageFailure, RegisterTable, TightStack } from "../ui/layout";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { useControlSectionLevel } from "./outline";
import { TextLink } from "../ui/layout/TextLink";

const eventLabels = new Map([
  ...controlEventLabels,
  ["control_evidence_attached", () => translate("evidenceLinked")],
  [controlEvidenceRemoved, () => translate("evidenceUnlinked")],
  [controlEvidenceConfirmed, () => translate("documentConfirmed")],
  ["control_manual_evidence_recorded", () => translate("manualEvidenceRecorded")],
  ["control_evidence_requested", () => translate("evidenceRequested")],
  ["control_evidence_submitted", () => translate("evidenceSubmitted")],
  ["control_evidence_submission_reviewed", () => translate("evidenceSubmissionReviewed")],
  ["framework_requirement_mapped", () => translate("frameworkRequirementMapped")],
  ["framework_requirement_unmapped", () => translate("frameworkRequirementUnmapped")],
  ["control_scope_unlinked", () => translate("scopeAssignmentRemoved")],
  ["policy_control_linked", () => translate("policyLinked")],
  ["policy_control_unlinked", () => translate("policyUnlinked")],
  ["policy_control_link_restored", () => translate("policyLinkRestored")],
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
  const { t } = useTranslation("controls-frameworks");
  const label = event.unreadableKind !== null
    ? actionLabel(event)
    : eventLabels.get(event.kind)?.() ?? policyEventLabels.get(event.kind) ?? t("recordedActivity");
  const parts: string[] = [];
  const outcome = controlReviewOutcomeText(event);
  if (outcome !== null) parts.push(outcome);
  const evidence = linkedEvidenceText(event);
  if (evidence !== null) parts.push(evidence);
  if (event.controlRevision !== null) parts.push(t("revisionNumber", { value: event.controlRevision }));
  if (event.policyTitle !== null) {
    parts.push(event.policyRevision !== null ? t("revisionOfItem", { value: event.policyTitle, second: event.policyRevision }) : event.policyTitle);
  }
  if (event.evidenceRequestPrompt !== null) parts.push(event.evidenceRequestPrompt);
  return (
    <TightStack>
      <Text>{label}</Text>
      {parts.length > 0 && <InlineFacts items={parts} />}
      <LinkedEvidenceSource event={event} />
      {event.kind === dueDateChanged && event.previousDueOn !== null && event.dueOn !== null && (
        <Text type="supporting" color="secondary">
          {t("due")} <DateText value={event.previousDueOn} />{t("now")} <DateText value={event.dueOn} />
        </Text>
      )}
      {event.dueChangeReason !== null && <WrittenText type="supporting" color="secondary">{event.dueChangeReason}</WrittenText>}
    </TightStack>
  );
}

const WIDE_COLUMNS: TableColumn<ActivityEvent>[] = [
  { key: "time", get header() { return translate("time"); }, width: proportional(1), renderCell: (event) => <DateText value={event.recordedAt} withTime /> },
  {
    key: "actor",
    get header() { return translate("actor"); },
    width: proportional(1),
    renderCell: (event) => {
      const actor = actorOf(event);
      return <MemberPerson person={typeof actor === "string" ? undefined : actor} />;
    },
  },
  { key: "action", get header() { return translate("action"); }, width: proportional(2), renderCell: (event) => <ActionCell event={event} /> },
];

const STACKED_COLUMNS: TableColumn<ActivityEvent>[] = [
  {
    key: "event",
    get header() { return translate("events"); },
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
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const canOpenActivity = !lacksViewCapability(access, "activity");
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

  const hasPagination = state.kind === "ready" && (paging.page > 1 || state.loaded.nextBefore !== null);
  const allActivityLink = canOpenActivity ? (
    <TextLink
      href={workspaceHref("activity", new URLSearchParams({ recordType: "control", recordId: controlId }))}
      type="supporting"
      color="secondary"
    >
      {t("allWorkspaceActivity")}
    </TextLink>
  ) : null;

  return (
    <ContentStack as="section" aria-label={t("controlActivity")}>
      {state.kind === "loading" && (
        <RegionSkeleton label={t("loadingControlActivity")} rows={3} />
      )}
      {state.kind === "denied" && (
        <PageFailure
          kind="denied"
          announcement="status"
          title={t("activityIsUnavailableForYourRole")}
          description={t("onlyOperatorsWithWorkspaceActivityAccessCanRead")}
        />
      )}
      {state.kind === "error" && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadActivity")}
          onRetry={() => setAttempt((count) => count + 1)}
        />
      )}
      {state.kind === "ready" && (
        <>
          {state.pageError && (
            <PageFailure
              kind="load"
              title={paging.page > 1 ? t("couldNotLoadOlderActivity") : t("couldNotLoadActivity")}
              description={<>{t("showingActivityLoadedAt")} <DateText value={state.loaded.loadedAt} withTime />.</>}
              isRetrying={state.turning}
              onRetry={() => setAttempt((count) => count + 1)}
            />
          )}
          {state.loaded.events.length > 0 ? (
            <RegisterTable
              kind="log"
              aria-label={t("controlActivity")}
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
              headingLevel={sectionLevel}
              title={t("noActivityRecordedYet")}
              description={t("changesToThisControlItsEvidenceAndIts")}
            />
          )}
          {(hasPagination || allActivityLink) && (
            <InlineRow justify={hasPagination ? "between" : "start"}>
              {hasPagination && (
                <Pager
                  label={t("controlActivityPages")}
                  page={paging.page}
                  pageSize={REGISTER_PAGE_SIZE}
                  itemCount={state.loaded.events.length}
                  hasMore={state.pageError ? paging.page < paging.stack.length : state.loaded.nextBefore !== null}
                  isDisabled={state.turning}
                  onChange={goTo}
                />
              )}
              {allActivityLink}
            </InlineRow>
          )}
        </>
      )}
    </ContentStack>
  );
}
