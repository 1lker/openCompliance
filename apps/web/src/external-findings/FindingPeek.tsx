import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Facts, InlineRow, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { FindingPeekSkeleton } from "./FindingsFeedback";
import { findingStatus, type DetailState } from "./helpers";
import type { Finding } from "./transport";

export interface FindingPeekProps {
  isOpen: boolean;
  focusKey?: string | null;
  summary?: Finding;
  detailState: DetailState;
  isTester: boolean;
  isOperator: boolean;
  isDemoWorkspace: boolean;
  isRetest: boolean;
  viewer: MemberViewer;
  fullRecordHref: string;
  reportsTabHref: string;
  remediationTabHref: string;
  detailsTabHref: string;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onRetry: () => void;
  onOpenReportDrawer: () => void;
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
  isOperator,
  isDemoWorkspace,
  isRetest,
  viewer,
  fullRecordHref,
  reportsTabHref,
  remediationTabHref,
  detailsTabHref,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onRetry,
  onOpenReportDrawer,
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
      {isTester && (
        <Button
          label={isRetest ? "Record retest" : "Record original report"}
          variant="primary"
          onClick={onOpenReportDrawer}
        />
      )}
    </>
  ) : undefined;

  const reportCountText = !details
    ? undefined
    : details.nextBeforeRevision != null
      ? `Showing ${details.reports.length} newest`
      : details.reports.length === 1
        ? "1 revision"
        : `${details.reports.length} revisions`;

  return (
    <PeekPanel
      title={title}
      subtitle="External finding"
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
          description="This finding is not available in your current workspace scope."
          headingLevel={2}
        />
      ) : activeDetailState.kind === "error" ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load finding details"
          description="The finding and its report history could not be retrieved. Try again."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
        />
      ) : details ? (
        <>
          <PeekBlock>
            {status && <LifecycleText kind="finding" state={status} />}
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
            </Facts>
          </PeekBlock>

          <PeekBlock title="Scope">
            <WrittenText as="p">{details.scope}</WrittenText>
          </PeekBlock>

          <PeekBlock title="Sections">
            <TightStack>
              <InlineRow justify="between">
                <Link href={reportsTabHref}>Report history</Link>
                {reportCountText && (
                  <Text type="supporting" color="secondary" hasTabularNumbers>{reportCountText}</Text>
                )}
              </InlineRow>
              {isOperator && !isDemoWorkspace && (
                <InlineRow justify="between">
                  <Link href={remediationTabHref}>Remediation</Link>
                </InlineRow>
              )}
              <InlineRow justify="between">
                <Link href={detailsTabHref}>Details</Link>
              </InlineRow>
            </TightStack>
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}
