import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { Actions, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, personName } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { PeriodCoverageText } from "../ui/status/PeriodCoverageText";
import { changesControl } from "../workspace-session/capabilities";
import { DocumentPinDrawer } from "./DocumentPinDrawer";
import { pinDocumentVersion, type PinChoice } from "./documentPinsTransport";
import type { EvidencePeriod } from "./evidencePeriodsTransport";
import { evidenceLabel, evidenceTypeLabel } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import RequestSubmissionDrawer from "./RequestSubmissionDrawer";
import type { Control } from "./transport";
import { useControlEvidencePeriods } from "./useControlEvidencePeriods";
import { invalidateControlData } from "./useControlRegister";

const pinMessages: Record<string, string> = {
  revision_changed: "The control changed. Reload it, then pin the document again.",
  not_found: "That document version is no longer available.",
};

type PeriodTask =
  | { kind: "submit"; period: EvidencePeriod; requestId: string }
  | { kind: "upload"; period: EvidencePeriod };

/** A record count kept on one line when the text wraps. */
function records(count: number) {
  return `${count}\u00a0${count === 1 ? "record" : "records"}`;
}

/**
 * Records on another revision than the period's: a later revision counts and is named with how
 * many of the counted records it holds, an earlier one never counts.
 */
function otherRevisionNote(other: EvidencePeriod["otherRevisionEvidence"][number], counted: number) {
  if (!other.counted) return `${records(other.evidenceCount)} on revision ${other.revision}, not counted: an earlier revision`;
  if (other.evidenceCount === counted) return `Recorded on revision ${other.revision}, after this period ended`;
  return `${other.evidenceCount} of ${records(counted)} on revision ${other.revision}, recorded after this period ended`;
}

/**
 * Whether evidence covers the period, or that the revision it is judged by required none, then
 * that revision when it required none or is not the current one, and the records on other
 * revisions: a later revision counts, an earlier one never.
 */
function Coverage({ period, revision }: { period: EvidencePeriod; revision: number }) {
  return (
    <TightStack>
      <PeriodCoverageText state={period.state}
        detail={period.evidenceCount > 0 ? records(period.evidenceCount) : undefined} />
      {period.state === "not_required"
        ? <Text type="supporting" color="secondary">Under revision {period.revision}</Text>
        : period.revision !== revision && (
          <Text type="supporting" color="secondary">Judged under revision {period.revision}</Text>
        )}
      {period.otherRevisionEvidence.map((other) => (
        <Text key={other.revision} type="supporting" color="secondary">
          {otherRevisionNote(other, period.evidenceCount)}
        </Text>
      ))}
    </TightStack>
  );
}

function PeriodRequest({ period }: { period: EvidencePeriod }) {
  const request = period.request;
  if (!request) return <Text color="secondary">Not requested</Text>;
  return (
    <TightStack>
      <Person person={request.assignee} operator={request.assigneeActive} secondary={request.reassignedFrom
        ? `Asked instead of ${personName(request.reassignedFrom)}` : undefined} />
      {request.submitted
        ? <Text type="supporting" color="secondary">Submitted</Text>
        : <DueText date={request.dueOn} state={request.overdue ? "overdue" : "none"} prefix="Due" />}
    </TightStack>
  );
}

function PeriodDates({ period, id }: { period: EvidencePeriod; id?: string }) {
  return <Text id={id}><DateText value={period.start} /> – <DateText value={period.end} /></Text>;
}

function openRequestForUser(period: EvidencePeriod, memberId: string): string | null {
  const request = period.request;
  if ((period.state !== "open" && period.state !== "gap") || !request || request.submitted || !request.assigneeActive) {
    return null;
  }
  return request.assignee.id === memberId ? request.id : null;
}

function canUploadForPeriod(period: EvidencePeriod, canChange: boolean, memberId: string): boolean {
  return (period.state === "open" || period.state === "gap")
    && openRequestForUser(period, memberId) === null
    && canChange;
}

type PeriodRow = EvidencePeriod & { id: string; currentRevision: number };

/** Each calendar period of the control's evidence schedule, newest first, with its coverage and request. */
export default function ControlEvidencePeriods({
  access,
  control,
  refreshToken,
  onAccessError,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  refreshToken?: number;
  onAccessError: (failure: unknown) => boolean;
  onEvidenceChange?: (source: "document" | "request") => void;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [localRefresh, setLocalRefresh] = useState(0);
  const [task, setTask] = useState<PeriodTask>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const actionController = useRef<AbortController | null>(null);
  const requestKeyRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const canChange = changesControl(access, control);

  const { state, paging, loadOlder, retry } = useControlEvidencePeriods(
    access,
    control.id,
    onAccessError,
    (refreshToken ?? 0) + localRefresh,
  );

  useEffect(() => () => actionController.current?.abort(), []);

  async function pinPeriodDocument(next: PinChoice) {
    actionController.current?.abort();
    const controller = new AbortController();
    actionController.current = controller;
    const key = JSON.stringify([control.id, control.revision, next]);
    if (requestKeyRef.current?.key !== key) {
      requestKeyRef.current = { key, id: createRequestId() };
    }
    setBusy(true);
    setError("");
    try {
      const pinned = await pinDocumentVersion(
        access,
        control.id,
        control.revision,
        next,
        requestKeyRef.current.id,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      invalidateControlData(queryClient, access);
      requestKeyRef.current = undefined;
      setTask(undefined);
      toast.done(`${pinned.documentTitle}, version ${pinned.version}, pinned.`);
      setLocalRefresh((count) => count + 1);
      onEvidenceChange?.("document");
    } catch (failure) {
      if (controller.signal.aborted || onAccessError(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") requestKeyRef.current = undefined;
      setError((code && pinMessages[code]) ?? "The document could not be pinned. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const hasAnyAction = state.kind === "ready"
    && state.periods.some((period) =>
      openRequestForUser(period, access.memberId) !== null
      || canUploadForPeriod(period, canChange, access.memberId));

  const { wideColumns, stackedColumns } = useMemo(() => {
    function renderAction(period: PeriodRow, describedBy: string) {
      const requestId = openRequestForUser(period, access.memberId);
      if (requestId !== null) {
        return (
          <Button
            label="Submit evidence"
            variant="ghost"
            aria-describedby={describedBy}
            isDisabled={Boolean(task) || busy}
            onClick={() => { setError(""); setTask({ kind: "submit", period, requestId }); }}
          />
        );
      }
      if (canUploadForPeriod(period, canChange, access.memberId)) {
        return (
          <Button
            label="Upload evidence"
            variant="ghost"
            aria-describedby={describedBy}
            isDisabled={Boolean(task) || busy}
            onClick={() => { setError(""); setTask({ kind: "upload", period }); }}
          />
        );
      }
      return null;
    }

    const baseWide: TableColumn<PeriodRow>[] = [
      {
        key: "period",
        header: "Period",
        width: proportional(1),
        renderCell: (period) => <PeriodDates period={period} id={`evidence-period-${period.start}`} />,
      },
      {
        key: "coverage",
        header: "Evidence",
        width: proportional(1),
        renderCell: (period) => <Coverage period={period} revision={period.currentRevision} />,
      },
      {
        key: "request",
        header: "Requested from",
        width: proportional(1),
        renderCell: (period) => <PeriodRequest period={period} />,
      },
    ];
    if (hasAnyAction) {
      baseWide.push({
        key: "actions",
        header: "Actions",
        width: proportional(0.9),
        align: "end",
        renderCell: (period) => renderAction(period, `evidence-period-${period.start}`),
      });
    }

    const narrow: TableColumn<PeriodRow>[] = [
      {
        key: "period",
        header: "Period",
        width: proportional(1),
        renderCell: (period) => {
          const periodId = `evidence-period-${period.start}`;
          const action = renderAction(period, periodId);
          return (
            <TightStack>
              <PeriodDates period={period} id={periodId} />
              <Coverage period={period} revision={period.currentRevision} />
              <PeriodRequest period={period} />
              {action && <Actions>{action}</Actions>}
            </TightStack>
          );
        },
      },
    ];

    return { wideColumns: baseWide, stackedColumns: narrow };
  }, [access.memberId, busy, canChange, hasAnyAction, task]);

  return (
    <Region
      title="Evidence periods"
      level={sectionLevel}
      headingId="control-evidence-periods-heading"
      meta={evidenceLabel(control)}
    >
      {state.kind === "loading" && (
        <RegionSkeleton label="Loading evidence periods" rows={3} />
      )}
      {state.kind === "error" && (
        <PageFailure kind="load" title="Evidence periods could not be loaded." onRetry={retry} />
      )}
      {state.kind === "ready" && state.periods.length === 0 && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No evidence schedule"
          description={`Edit the control and choose ${evidenceTypeLabel("periodic_manual")} as its evidence type to ask for evidence each period.`}
        />
      )}
      {state.kind === "ready" && state.periods.length > 0 && (
        <RegisterTable
          kind="log"
          aria-labelledby="control-evidence-periods-heading"
          data={state.periods.map((period) => ({ ...period, id: period.start, currentRevision: state.revision }))}
          idKey="id"
          emptyState={false}
          columns={wideColumns}
          narrowColumns={stackedColumns}
        />
      )}
      {state.kind === "ready" && state.nextBefore !== null && paging === "error" && (
        <PageFailure
          kind="load"
          title="Older periods could not be loaded."
          onRetry={() => void loadOlder()}
        />
      )}
      {state.kind === "ready" && state.nextBefore !== null && paging !== "error" && (
        <Actions>
          <Button
            label="Load older periods"
            variant="secondary"
            isLoading={paging === "loading"}
            onClick={() => void loadOlder()}
          />
        </Actions>
      )}
      <OverlayPresence value={task?.kind === "submit" ? task : null}>
        {(activeTask) => (
          <RequestSubmissionDrawer
            access={access}
            controlId={control.id}
            requestId={activeTask.requestId}
            onClose={() => setTask(undefined)}
            onSubmitted={(message) => {
              invalidateControlData(queryClient, access);
              setTask(undefined);
              toast.done(message);
              setLocalRefresh((count) => count + 1);
              onEvidenceChange?.("request");
            }}
            onAccessError={onAccessError}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "upload" ? task : null}>
        {(activeTask) => (
          <DocumentPinDrawer
            isOpen
            access={access}
            onAccessError={onAccessError}
            busy={busy}
            error={error}
            label="Upload evidence"
            subtitle={`${formatDate(activeTask.period.start)} – ${formatDate(activeTask.period.end)}`}
            submitLabel="Pin version"
            uploadSubmitLabel="Upload and pin"
            initialMode="upload"
            periodRange={{
              start: activeTask.period.start as ISODateString,
              end: activeTask.period.end as ISODateString,
            }}
            onPin={(next) => void pinPeriodDocument(next)}
            onClose={() => { if (!busy) setTask(undefined); }}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
