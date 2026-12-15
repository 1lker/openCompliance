import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import {
  Actions,
  EmptyState,
  InlineFacts,
  PageFailure,
  Region,
  RegisterTable,
  RowHoverActions,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, personName } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { PeriodCoverageText } from "../ui/status/PeriodCoverageText";
import { changesControl } from "../workspace-session/capabilities";
import { DocumentPinDrawer } from "./DocumentPinDrawer";
import { canUploadDocuments } from "./DocumentVersionPicker";
import type { EvidencePeriod } from "./evidencePeriodsTransport";
import { evidenceLabelParts, evidenceTypeLabel } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import RequestSubmissionDrawer from "./RequestSubmissionDrawer";
import type { Control } from "./transport";
import { useControlEvidencePeriods } from "./useControlEvidencePeriods";
import { invalidateControlData } from "./useControlRegister";
import { useDocumentPinAction } from "./useDocumentPinAction";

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

/**
 * Who the period's request is assigned to and where it stands, as plain text: the coverage column already marks the
 * period, and passing evidence that covers it closes the request. A failed check covers the period but leaves the
 * request waiting.
 */
function PeriodRequest({ period }: { period: EvidencePeriod }) {
  const request = period.request;
  if (!request) return <Text color="secondary">Not requested</Text>;
  return (
    <TightStack>
      <Person person={request.assignee} operator={request.assigneeActive} secondary={request.reassignedFrom
        ? `Asked instead of ${personName(request.reassignedFrom)}` : undefined} />
      {request.submitted
        ? <Text type="supporting" color="secondary">Submitted</Text>
        : request.covered
          ? <Text type="supporting" color="secondary">{lifecycleEntry("evidence_request", "covered").label}</Text>
          : <DueText date={request.dueOn} state={request.overdue ? "overdue" : "none"} prefix="Due" />}
    </TightStack>
  );
}

function PeriodDates({ period, id }: { period: EvidencePeriod; id?: string }) {
  return <Text id={id}><DateText value={period.start} /> – <DateText value={period.end} /></Text>;
}

function openRequestForUser(period: EvidencePeriod, memberId: string): string | null {
  const request = period.request;
  if (period.state === "not_required" || !request || request.submitted || request.covered || !request.assigneeActive) {
    return null;
  }
  return request.assignee.id === memberId ? request.id : null;
}

/**
 * Whether a member who may add evidence is offered Upload evidence on a period. A period with a request follows the
 * request's own state: while it waits (not submitted, not covered by passing evidence), anyone but its assignee, who
 * submits instead, may upload, also when only a failed check is linked to the period. A period without a request
 * takes uploads while it is open or has a gap.
 */
function canUploadForPeriod(period: EvidencePeriod, canUpload: boolean, memberId: string): boolean {
  if (!canUpload || period.state === "not_required" || openRequestForUser(period, memberId) !== null) return false;
  const request = period.request;
  if (request) return !request.submitted && !request.covered;
  return period.state === "open" || period.state === "gap";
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
  const canUpload = !control.retirement && changesControl(access, control) && canUploadDocuments(access);
  const pinAction = useDocumentPinAction({
    access,
    control,
    onAccessError,
    onPinned: () => {
      setTask(undefined);
      setLocalRefresh((count) => count + 1);
      onEvidenceChange?.("document");
    },
  });
  const busy = pinAction.busy;

  const { state, paging, loadOlder, retry } = useControlEvidencePeriods(
    access,
    control.id,
    onAccessError,
    (refreshToken ?? 0) + localRefresh,
  );

  const hasAnyAction = !control.retirement
    && state.kind === "ready"
    && state.periods.some((period) =>
      openRequestForUser(period, access.memberId) !== null
      || canUploadForPeriod(period, canUpload, access.memberId));

  const { wideColumns, stackedColumns } = useMemo(() => {
    function renderAction(period: PeriodRow, describedBy: string) {
      if (control.retirement) return null;
      const requestId = openRequestForUser(period, access.memberId);
      if (requestId !== null) {
        return (
          <Button
            label="Submit evidence"
            variant="ghost"
            aria-describedby={describedBy}
            isDisabled={Boolean(task) || busy}
            onClick={() => setTask({ kind: "submit", period, requestId })}
          />
        );
      }
      if (canUploadForPeriod(period, canUpload, access.memberId)) {
        return (
          <Button
            label="Upload evidence"
            variant="ghost"
            aria-describedby={describedBy}
            isDisabled={Boolean(task) || busy}
            onClick={() => { pinAction.clear(); setTask({ kind: "upload", period }); }}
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
        header: <VisuallyHidden>Actions</VisuallyHidden>,
        width: proportional(0.9),
        align: "end",
        renderCell: (period) => {
          const action = renderAction(period, `evidence-period-${period.start}`);
          return action ? <RowHoverActions>{action}</RowHoverActions> : null;
        },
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
  }, [access.memberId, busy, canUpload, control.retirement, hasAnyAction, task]);

  return (
    <Region
      title="Evidence periods"
      level={sectionLevel}
      headingId="control-evidence-periods-heading"
      meta={<InlineFacts items={evidenceLabelParts(control)} />}
    >
      {state.kind === "loading" && (
        <RegionSkeleton label="Loading evidence periods" rows={3} />
      )}
      {state.kind === "error" && (
        <PageFailure kind="load" title="Evidence periods could not be loaded." onRetry={retry} />
      )}
      {state.kind === "ready" && state.periods.length === 0 && (
        <EmptyState
          headingLevel={subsectionLevel}
          variant="first-use"
          placement="region"
          hint={`Edit the control and choose ${evidenceTypeLabel("periodic_manual")} as its evidence type to ask for evidence each period.`}
        >
          No evidence schedule
        </EmptyState>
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
            error={pinAction.error}
            label="Upload evidence"
            subtitle={`${formatDate(activeTask.period.start)} – ${formatDate(activeTask.period.end)}`}
            submitLabel="Pin document"
            uploadSubmitLabel="Upload and pin"
            initialMode="upload"
            periodRange={{
              start: activeTask.period.start as ISODateString,
              end: activeTask.period.end as ISODateString,
            }}
            onPin={(next, source) => void pinAction.pin(next, { afterUpload: source.uploaded })}
            onClose={() => { if (!busy) setTask(undefined); }}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
