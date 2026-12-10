import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Actions, Region, RegisterTable, TightStack } from "../ui/layout";
import { Person, personName } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { PeriodCoverageText } from "../ui/status/PeriodCoverageText";
import type { EvidencePeriod } from "./evidencePeriodsTransport";
import { evidenceLabel, evidenceTypeLabel } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useControlEvidencePeriods } from "./useControlEvidencePeriods";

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

function PeriodDates({ period }: { period: EvidencePeriod }) {
  return <Text><DateText value={period.start} /> – <DateText value={period.end} /></Text>;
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
      <TightStack>
        <PeriodDates period={period} />
        <Coverage period={period} revision={period.currentRevision} />
        <PeriodRequest period={period} />
      </TightStack>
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
        <RegisterTable
          kind="log"
          aria-labelledby="control-evidence-periods-heading"
          data={state.periods.map((period) => ({ ...period, id: period.start, currentRevision: state.revision }))}
          idKey="id"
          emptyState={false}
          columns={WIDE_COLUMNS}
          narrowColumns={STACKED_COLUMNS}
        />
      )}
      {state.kind === "ready" && state.nextBefore !== null && paging === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Older periods could not be loaded."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void loadOlder()} />}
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
    </Region>
  );
}
