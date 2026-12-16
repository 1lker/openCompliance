import { useTranslation } from "react-i18next";
import { formatCount } from "../i18n/incidents-actions-registers";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { withRegisterLocale } from "../i18n/RegisterLocale";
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
  const { t } = useTranslation("incidents-actions-registers");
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
  const title = details?.title ?? summary?.title ?? t("externalFinding");
  const status = details
    ? findingStatus(details, details.reports)
    : summary
      ? findingStatus(summary)
      : undefined;

  const footer = details ? (
    <>
      <Button label={t("openFullRecord")} variant="secondary" href={fullRecordHref} />
      {isTester ? (
        <Button
          label={isRetest ? t("recordRetest") : t("recordOriginalReport")}
          variant="primary"
          onClick={onOpenReportDrawer}
        />
      ) : remediation.primary}
    </>
  ) : undefined;

  const reportCountText = !details
    ? undefined
    : details.nextBeforeRevision != null
      ? t("latestReports", { total: formatCount(details.reports.length) })
      : t("revisionCount", { count: details.reports.length, total: formatCount(details.reports.length) });

  return withRegisterLocale(
    <PeekPanel
      title={title}
      subtitle={t("externalFinding")}
      status={details && status ? <RegisterLifecycle kind="finding" state={status} /> : undefined}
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
          title={t("findingUnavailable")}
          description={t("thisFindingCouldNotBeFoundOr")}
          headingLevel={3}
        />
      ) : activeDetailState.kind === "error" ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadFindingDetails")}
          description={t("theFindingAndItsReportHistoryCould")}
          onRetry={onRetry}
        />
      ) : details ? (
        <>
          <PeekBlock>
            <Facts placement="peek">
              <MetadataListItem label={t("assignedTester")}>
                {people(details.tester ?? details.testerMemberId)}
              </MetadataListItem>
              <MetadataListItem label={t("remediationOwner")}>
                {people(details.remediationOwner ?? details.remediationOwnerMemberId)}
              </MetadataListItem>
              <MetadataListItem label={t("assignedBy")}>
                {people(details.createdBy ?? details.createdByMemberId)}
              </MetadataListItem>
              <MetadataListItem label={t("created")}>
                <DateText value={details.createdAt} withTime />
              </MetadataListItem>
              {remediation.task && (
                <MetadataListItem label={t("remediation")}>
                  <TightStack>
                    <RemediationStatusText status={remediation.task.status} />
                    {remediation.task.owner && (
                      <Person person={remediation.task.owner} operator={!remediation.task.unowned} />
                    )}
                    {remediation.task.unowned && remediation.task.owner && (
                      <RegisterLifecycle kind="remediation" state="needs_owner" />
                    )}
                  </TightStack>
                </MetadataListItem>
              )}
              {reportCountText && (
                <MetadataListItem label={t("reports")}>
                  <Text hasTabularNumbers>{reportCountText}</Text>
                </MetadataListItem>
              )}
            </Facts>
          </PeekBlock>

          <PeekBlock title={t("scope")}>
            <WrittenText as="p">{details.scope}</WrittenText>
          </PeekBlock>
        </>
      ) : null}
    </PeekPanel>
  );
}
