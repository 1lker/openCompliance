import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { FindingPeekSkeleton } from "./FindingsFeedback";
import { findingStatus, type DetailState } from "./helpers";
import type { Finding } from "./transport";

const NARROW_QUERY = "(width < 40rem)";

export interface FindingPeekProps {
  isOpen: boolean;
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
  onRetry: () => void;
  onOpenReportDrawer: () => void;
}

/**
 * Heavy-record peek over the External Findings register (DESIGN.md 1.2 & 1.3): summary facts,
 * scope, section links, and footer action to open the full finding record page.
 */
export function FindingPeek({
  isOpen,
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
  onRetry,
  onOpenReportDrawer,
}: FindingPeekProps) {
  const narrow = useMediaQuery(NARROW_QUERY);
  const people = useMemberPeople(viewer);
  const details = detailState.kind === "ready" ? detailState.details : undefined;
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

  const reportCount = details?.reports.length ?? summary?.reportCount;
  const reportCountText = reportCount === undefined
    ? undefined
    : reportCount === 1
      ? "1 revision"
      : `${reportCount} revisions`;

  return (
    <InfoDrawer
      title={title}
      subtitle="External finding"
      isOpen={isOpen}
      onClose={onClose}
      footer={footer}
    >
      {detailState.kind === "loading" && !details ? (
        <FindingPeekSkeleton />
      ) : detailState.kind === "unavailable" ? (
        <EmptyState
          isCompact
          title="Finding unavailable"
          description="This finding is not available in your current workspace scope."
          headingLevel={2}
        />
      ) : detailState.kind === "error" ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load finding details"
          description="The finding and its report history could not be retrieved. Try again."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
        />
      ) : details ? (
        <VStack gap={5}>
          {status && <LifecycleText kind="finding" state={status} />}

          <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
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
          </MetadataList>

          <Divider />

          <VStack as="section" gap={2} aria-labelledby="finding-peek-scope">
            <Heading level={3} accessibilityLevel={2} id="finding-peek-scope">Scope</Heading>
            <WrittenText as="p">{details.scope}</WrittenText>
          </VStack>

          <Divider />

          <VStack as="section" gap={2} aria-labelledby="finding-peek-sections">
            <Heading level={3} accessibilityLevel={2} id="finding-peek-sections">Sections</Heading>
            <VStack gap={2}>
              <HStack justify="between" vAlign="center" gap={2}>
                <Link href={reportsTabHref}>Report history</Link>
                {reportCountText && (
                  <Text type="supporting" color="secondary" hasTabularNumbers>{reportCountText}</Text>
                )}
              </HStack>
              {isOperator && !isDemoWorkspace && (
                <HStack justify="between" vAlign="center" gap={2}>
                  <Link href={remediationTabHref}>Remediation</Link>
                </HStack>
              )}
              <HStack justify="between" vAlign="center" gap={2}>
                <Link href={detailsTabHref}>Details</Link>
              </HStack>
            </VStack>
          </VStack>
        </VStack>
      ) : null}
    </InfoDrawer>
  );
}
