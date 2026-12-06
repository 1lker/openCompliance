import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { DateText } from "../ui/DateText";
import { Person, personName } from "../ui/Person";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { PeriodCoverageText } from "../ui/status/PeriodCoverageText";
import type { EvidencePeriod } from "./evidencePeriodsTransport";
import { evidenceLabel, evidenceTypeLabel } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useControlEvidencePeriods } from "./useControlEvidencePeriods";

/** Placeholder rows while the first page loads: the latest period and the two before it. */
const PENDING_ROWS = ["current", "previous", "earlier"] as const;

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
    <VStack gap={0.5}>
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
    </VStack>
  );
}

function PeriodRequest({ period }: { period: EvidencePeriod }) {
  const request = period.request;
  if (!request) return <Text type="body" color="secondary">Not requested</Text>;
  return (
    <VStack gap={0.5}>
      <Person person={request.assignee} operator={request.assigneeActive} secondary={request.reassignedFrom
        ? `Asked instead of ${personName(request.reassignedFrom)}` : undefined} />
      {request.submitted
        ? <Text type="supporting" color="secondary">Submitted</Text>
        : <DueText date={request.dueOn} state={request.overdue ? "overdue" : "none"} prefix="Due" />}
    </VStack>
  );
}

function PeriodDates({ period }: { period: EvidencePeriod }) {
  return <Text type="body"><DateText value={period.start} /> – <DateText value={period.end} /></Text>;
}

type PeriodRow = EvidencePeriod & { id: string; currentRevision: number };

const WIDE_COLUMNS: TableColumn<PeriodRow>[] = [
  { key: "period", header: "Period", width: proportional(1), renderCell: (period) => <PeriodDates period={period} /> },
  { key: "coverage", header: "Evidence", width: proportional(1), renderCell: (period) => <Coverage period={period} revision={period.currentRevision} /> },
  { key: "request", header: "Requested from", width: proportional(1), renderCell: (period) => <PeriodRequest period={period} /> },
];

/** Below 40rem each period is one stacked cell: dates, coverage, then the request. */
const STACKED_COLUMNS: TableColumn<PeriodRow>[] = [
  {
    key: "period", header: "Period", width: proportional(1),
    renderCell: (period) => (
      <VStack gap={1}>
        <PeriodDates period={period} />
        <Coverage period={period} revision={period.currentRevision} />
        <PeriodRequest period={period} />
      </VStack>
    ),
  },
];

/** Each calendar period of the control's evidence schedule, newest first, with its coverage and request. */
export default function ControlEvidencePeriods({
  access,
  control,
  onAccessError,
}: {
  access: WorkspaceAccess;
  control: Control;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const { state, paging, loadOlder, retry } = useControlEvidencePeriods(access, control.id, onAccessError);
  const narrow = useNarrowViewport();
  return (
    <Region
      title="Evidence periods"
      level={sectionLevel}
      headingId="control-evidence-periods-heading"
      meta={evidenceLabel(control)}
    >
      {state.kind === "loading" && (
        <VStack gap={2}>
          <VisuallyHidden role="status">Loading evidence periods</VisuallyHidden>
          <VStack gap={2} aria-busy="true" aria-hidden="true">
            {PENDING_ROWS.map((row) => <Skeleton key={row} width="min(80%, 28rem)" height="var(--spacing-4)" radius={1} />)}
          </VStack>
        </VStack>
      )}
      {state.kind === "error" && (
        <Banner status="error" role="alert" title="Evidence periods could not be loaded." endContent={<Button label="Retry" variant="secondary" onClick={retry} />} />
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
        <Table
          aria-labelledby="control-evidence-periods-heading"
          data={state.periods.map((period) => ({ ...period, id: period.start, currentRevision: state.revision }))}
          idKey="id"
          density="compact"
          dividers="rows"
          hasHover
          verticalAlign="middle"
          emptyState={false}
          columns={narrow ? STACKED_COLUMNS : WIDE_COLUMNS}
        />
      )}
      {state.kind === "ready" && state.nextBefore !== null && (
        <VStack hAlign="start" gap={1}>
          {paging === "error" && <Banner status="error" role="alert" title="Older periods could not be loaded. Try again." />}
          <Button label="Load older periods" variant="secondary" isLoading={paging === "loading"} onClick={() => void loadOlder()} />
        </VStack>
      )}
    </Region>
  );
}
