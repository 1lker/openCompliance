import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Facts, PageFailure, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { WrittenText } from "../ui/WrittenText";
import { FindingPeekSkeleton } from "./FindingsFeedback";
import { findingStatus, type DetailState } from "./helpers";
import type { Finding } from "./transport";
import type { FindingRemediation } from "./useFindingRemediation";

export interface FindingPeekProps {
  isOpen: boolean;
  focusKey?: string | null;
  summary?: Finding;
  detailState: DetailState;
  isTester: boolean;
  isRetest: boolean;
  viewer: MemberViewer;
  fullRecordHref: string;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onRetry: () => void;
  onOpenReportDrawer: () => void;
  /** The finding's remediation, read once for the peek and the record page. */
  remediation: FindingRemediation;
}

/**
 * Heavy-record peek over the External Findings register (DESIGN.md 1.2 & 1.3): summary facts,
 * scope, section links, and footer action to open the full finding record page.
 */
export function FindingPeek({
  isOpen,
  focusKey,
  summary,
  detailState,
  isTester,
  isRetest,
  viewer,
  fullRecordHref,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onRetry,
  onOpenReportDrawer,
  remediation,
}: FindingPeekProps) {
  const people = useMemberPeople(viewer);
  const matchesFocus = !focusKey || (
    detailState.kind === "ready"
      ? detailState.details.id === focusKey
      : detailState.kind === "idle"
        ? false
        : detailState.findingId === focusKey
  );
  const activeDetailState: DetailState = matchesFocus
    ? detailState
    : focusKey
      ? { kind: "loading", findingId: focusKey }
      : detailState;
  const details = activeDetailState.kind === "ready" ? activeDetailState.details : undefined;
  const title = details?.title ?? summary?.title ?? "External finding";
  const status = details
    ? findingStatus(details, details.reports)
    : summary
      ? findingStatus(summary)
      : undefined;

  const footer = details ? (
    <>
      <Button label="Open full record" variant="secondary" href={fullRecordHref} />
      {isTester ? (
        <Button
          label={isRetest ? "Record retest" : "Record original report"}
          variant="primary"
          onClick={onOpenReportDrawer}
        />
      ) : remediation.primary}
    </>
  ) : undefined;

  const reportCountText = !details
    ? undefined
    : details.nextBeforeRevision != null
      ? `${details.reports.length} newest`
      : details.reports.length === 1
        ? "1 revision"
        : `${details.reports.length} revisions`;

  return (
    <PeekPanel
      title={title}
      subtitle="External finding"
      status={details && status ? <LifecycleText kind="finding" state={status} /> : undefined}
      isOpen={isOpen}
      focusKey={focusKey}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      footer={footer}
    >
      {activeDetailState.kind === "loading" && !details ? (
        <FindingPeekSkeleton />
      ) : activeDetailState.kind === "unavailable" ? (
        <EmptyState
          isCompact
          title="Finding unavailable"
          description="This finding could not be found or you do not have access to it."
          headingLevel={3}
        />
      ) : activeDetailState.kind === "error" ? (
        <PageFailure
          kind="load"
          title="Could not load finding details"
          description="The finding and its report history could not be retrieved. Try again."
          onRetry={onRetry}
        />
      ) : details ? (
        <>
          <PeekBlock>
            <Facts placement="peek">
              <MetadataListItem label="Assigned tester">
                {people(details.tester ?? details.testerMemberId)}
              </MetadataListItem>
              <MetadataListItem label="Remediation owner">
                {people(details.remediationOwner ?? details.remediationOwnerMemberId)}
              </MetadataListItem>
              <MetadataListItem label="Assigned by">
                {people(details.createdBy ?? details.createdByMemberId)}
              </MetadataListItem>
              <MetadataListItem label="Created">
                <DateText value={details.createdAt} withTime />
              </MetadataListItem>
              {remediation.task && (
                <MetadataListItem label="Remediation">
                  <TightStack>
                    <RemediationStatusText status={remediation.task.status} />
                    {remediation.task.owner && (
                      <Person person={remediation.task.owner} operator={!remediation.task.unowned} />
                    )}
                    {remediation.task.unowned && remediation.task.owner && (
                      <LifecycleText kind="remediation" state="needs_owner" />
                    )}
                  </TightStack>
                </MetadataListItem>
              )}
              {reportCountText && (
                <MetadataListItem label="Reports">
                  <Text hasTabularNumbers>{reportCountText}</Text>
                </MetadataListItem>
              )}
            </Facts>
          </PeekBlock>

          <PeekBlock title="Scope">
            <WrittenText as="p">{details.scope}</WrittenText>
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}
