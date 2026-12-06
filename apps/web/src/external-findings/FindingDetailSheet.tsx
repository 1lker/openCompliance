import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode, Ref } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { formatBytes } from "../evidence-documents/transport";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { SIGNED_IN_PERSON_LABEL, useMemberPeople } from "../people/useMemberPeople";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
import { PageHeader } from "../ui/PageHeader";
import { personName, personStatus, UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { FindingRecordSkeleton } from "./FindingsFeedback";
import { FindingRemediationSection } from "./FindingRemediationSection";
import { findingStatus, type DetailState, type FindingsTab } from "./helpers";
import type { RecordReportDrawerProps } from "./RecordReportDrawer";
import { reportFileHref, type Report } from "./transport";

function recorderFact(
  member: PersonRecord | string,
  viewer: WorkspaceAccess,
  roster: ReturnType<typeof useExampleRoster>["state"],
): ReactNode {
  let resolved: PersonRecord | null = null;
  if (typeof member !== "string") {
    resolved = member;
  } else if (roster.kind === "ready" && roster.roster.workspaceId === viewer.workspaceId) {
    const listed = roster.roster.members.find((candidate) => candidate.memberId === member);
    if (listed) resolved = { id: member, displayName: listed.displayName, active: true };
  }
  if (!resolved) {
    return (
      <>
        Recorded by <bdi>{UNKNOWN_MEMBER_LABEL}</bdi>
        {member === viewer.memberId ? ` (${SIGNED_IN_PERSON_LABEL})` : ""}
      </>
    );
  }
  const displayName = resolved.displayName.trim();
  const name = personName(resolved);
  const details = [
    resolved.id === viewer.memberId ? SIGNED_IN_PERSON_LABEL : null,
    personStatus(resolved),
    !displayName ? resolved.id : null,
  ].filter((part): part is string => Boolean(part));
  return (
    <>
      Recorded by <bdi>{name}</bdi>
      {details.length > 0 && <> (<span>{details.join(", ")}</span>)</>}
    </>
  );
}

export interface FindingDetailSheetProps {
  detailState: DetailState;
  activeTab: FindingsTab;
  access: WorkspaceAccess;
  isTester: boolean;
  isOperator: boolean;
  listHref: string;
  detailHeadingRef: Ref<HTMLHeadingElement>;
  reportPage: number;
  loadingOlderReports: boolean;
  loadOlderReportsError: string;
  staleBanner?: ReactNode;
  reportFormProps: RecordReportDrawerProps;
  onTabChange: (tab: FindingsTab) => void;
  onRetryDetail: () => void;
  onReportPageChange: (targetPage: number) => void;
  onAccessChange: (error?: ApiError) => void;
}

/**
 * Three-layer Report history row (DESIGN-GATE check 5, IAN-301):
 * 1. Revision number + outcome with status mark
 * 2. One supporting line (recorder, assessment date, stored file link or custodian reference)
 * 3. Summary body text
 * No report ID or hash/digest chip appears in the row; technical receipts live in the Details tab.
 */
function ReportHistoryRow({
  report,
  recorder,
}: {
  report: Report;
  recorder: ReactNode;
}) {
  return (
    <ListItem
      align="start"
      label={(
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Text weight="semibold" hasTabularNumbers>Revision {report.revisionNumber}</Text>
          <LifecycleText kind="finding" state={report.outcome} />
        </HStack>
      )}
      description={(
        <VStack gap={1.5}>
          <Text type="supporting" color="secondary" hasTabularNumbers className="oc-facts-line">
            <Fact>{recorder}</Fact>
            <Fact>Assessed <DateText value={report.assessedOn} /></Fact>
            <Fact>
              {report.file ? (
                <>
                  <Link href={reportFileHref(report.findingId, report.id)} download>
                    <bdi>{report.file.fileName}</bdi>
                  </Link>
                  {` (${formatBytes(report.file.sizeBytes)})`}
                </>
              ) : (
                <bdi>{report.documentReference}</bdi>
              )}
            </Fact>
          </Text>
          <WrittenText>{report.summary}</WrittenText>
        </VStack>
      )}
    />
  );
}

/** Technical receipt for one report revision, shown only in the Details tab (DESIGN.md Identifiers). */
function ReportReceipt({ report, narrow }: { report: Report; narrow: boolean }) {
  const { file } = report;
  return (
    <VStack gap={3}>
      <Heading level={3}>Revision {report.revisionNumber}</Heading>
      <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
        <MetadataListItem label="Recorded">
          <DateText value={report.recordedAt} withTime />
        </MetadataListItem>
        <MetadataListItem label="Report document">
          {file ? (
            <VStack gap={1}>
              <Link href={reportFileHref(report.findingId, report.id)} download>
                <bdi>{file.fileName}</bdi>
              </Link>
              <Text type="supporting" color="secondary" hasTabularNumbers className="oc-facts-line">
                <Fact>{formatBytes(file.sizeBytes)}</Fact>
                <Fact>Uploaded <DateText value={file.uploadedAt} /></Fact>
              </Text>
            </VStack>
          ) : (
            <VStack gap={1}>
              <ReferenceOnly />
              <Text type="supporting" color="secondary">
                Custodian reference: <bdi>{report.documentReference}</bdi>
              </Text>
            </VStack>
          )}
        </MetadataListItem>
        <MetadataListItem label="Revision fingerprint">
          <Identifier value={file ? file.digest : report.documentDigest} label="revision fingerprint" />
        </MetadataListItem>
        <MetadataListItem label="Report ID">
          <Identifier value={report.id} label="report ID" />
        </MetadataListItem>
      </MetadataList>
    </VStack>
  );
}

/**
 * Full finding record page built on the Astryx `detail-page` frame (capped 960 px column,
 * unframed multi-column vertical facts per `table-page`, `TabList`, and `Divider`-separated
 * sections on one left content line).
 */
export function FindingDetailSheet({
  detailState,
  activeTab,
  access,
  isTester,
  isOperator,
  listHref,
  detailHeadingRef,
  reportPage,
  loadingOlderReports,
  loadOlderReportsError,
  staleBanner,
  reportFormProps,
  onTabChange,
  onRetryDetail,
  onReportPageChange,
  onAccessChange,
}: FindingDetailSheetProps) {
  const narrow = useIsNarrow();
  const people = useMemberPeople(access);
  const { state: roster } = useExampleRoster(true);
  const ready = detailState.kind === "ready";
  useOwnPageHeader(true);
  useRecordTitle(ready ? detailState.details.title : undefined);

  const crumbs = (
    <Breadcrumbs label="Finding navigation">
      <BreadcrumbItem href={listHref}>External findings</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{ready ? detailState.details.title : "Finding"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailState.kind === "loading") {
    return (
      <VStack id="finding-detail">
        <Layout
          height="auto"
          contentWidth={960}
          padding={0}
          content={(
            <LayoutContent padding={0} isScrollable={false}>
              <VStack gap={6}>
                {crumbs}
                <FindingRecordSkeleton />
              </VStack>
            </LayoutContent>
          )}
        />
      </VStack>
    );
  }

  if (detailState.kind === "unavailable") {
    return (
      <VStack id="finding-detail">
        <Layout
          height="auto"
          contentWidth={960}
          padding={0}
          content={(
            <LayoutContent padding={0} isScrollable={false}>
              <VStack gap={6}>
                {crumbs}
                <EmptyState
                  title="Finding unavailable"
                  description="This finding is not available in your current workspace scope."
                  headingLevel={2}
                  actions={<Button label="Back to findings" variant="secondary" href={listHref} />}
                />
              </VStack>
            </LayoutContent>
          )}
        />
      </VStack>
    );
  }

  if (detailState.kind === "error") {
    return (
      <VStack id="finding-detail">
        <Layout
          height="auto"
          contentWidth={960}
          padding={0}
          content={(
            <LayoutContent padding={0} isScrollable={false}>
              <VStack gap={6}>
                {crumbs}
                <Banner
                  status="error"
                  role="alert"
                  title={<Heading level={2}>Could not load finding details</Heading>}
                  description="The finding and its report history could not be retrieved. Try again."
                  endContent={<Button label="Retry" variant="secondary" onClick={onRetryDetail} />}
                />
              </VStack>
            </LayoutContent>
          )}
        />
      </VStack>
    );
  }

  if (!ready) {
    return null;
  }

  const { details, latestReport } = detailState;
  const showRemediationTab = isOperator && access.workspaceId !== "demo";
  const effectiveTab: FindingsTab = activeTab === "remediation" && !showRemediationTab ? "reports" : activeTab;
  const status = findingStatus(details, latestReport ? [latestReport] : details.reports);
  const hasMultipleReportPages = reportPage > 1 || details.nextBeforeRevision != null;
  const reportHistoryMeta = hasMultipleReportPages
    ? `Showing ${details.reports.length} on page ${reportPage}`
    : `${details.reports.length} ${details.reports.length === 1 ? "revision" : "revisions"}`;

  return (
    <VStack
      as="article"
      id="finding-detail"
      aria-label={details.title}
    >
      <Layout
        height="auto"
        contentWidth={960}
        padding={0}
        header={(
          <LayoutHeader padding={0} paddingBlockEnd={0}>
            <VStack gap={6}>
              {staleBanner}
              <VStack gap={3}>
                {crumbs}
                <PageHeader
                  title={details.title}
                  headingRef={detailHeadingRef}
                  primaryAction={isTester ? (
                    <Button
                      label={reportFormProps.isRetest ? "Record retest" : "Record original report"}
                      variant="primary"
                      onClick={() => reportFormProps.onOpenChange(true)}
                    />
                  ) : undefined}
                />
              </VStack>

              <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
                <MetadataListItem label="Status">
                  <LifecycleText kind="finding" state={status} />
                </MetadataListItem>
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

              <TabList
                value={effectiveTab}
                onChange={(value) => onTabChange(value as FindingsTab)}
                hasDivider
                isFullBleed
                aria-label="Finding sections"
              >
                <Tab
                  value="reports"
                  label="Reports"
                  endContent={hasMultipleReportPages
                    ? undefined
                    : <Text type="supporting" hasTabularNumbers>{details.reports.length}</Text>}
                />
                {showRemediationTab && <Tab value="remediation" label="Remediation" />}
                <Tab value="details" label="Details" />
              </TabList>
            </VStack>
          </LayoutHeader>
        )}
        content={(
          <LayoutContent padding={0} isScrollable={false}>
            <VStack gap={6} paddingBlockStart={6}>
              {effectiveTab === "reports" && (
                <VStack gap={6}>
                  <Region title="Scope" headingId="finding-scope-heading" level={2}>
                    <WrittenText as="p">{details.scope}</WrittenText>
                  </Region>

                  <Divider />

                  <Region
                    title="Report history"
                    headingId="report-history-heading"
                    level={2}
                    meta={reportHistoryMeta}
                  >
                    <VStack gap={4}>
                      {details.reports.length === 0 ? (
                        <EmptyState
                          isCompact
                          headingLevel={3}
                          title="No reports recorded yet"
                          description={isTester
                            ? "Record the original report to begin the history."
                            : "Waiting for the assigned tester to record the original report."}
                        />
                      ) : (
                        <List density="balanced" hasDividers edge="flush" aria-labelledby="report-history-heading">
                          {details.reports.map((report) => (
                            <ReportHistoryRow
                              key={report.id}
                              report={report}
                              recorder={recorderFact(report.recordedBy ?? report.recordedByMemberId, access, roster)}
                            />
                          ))}
                        </List>
                      )}

                      {loadOlderReportsError && (
                        <Banner
                          status="error"
                          role="alert"
                          title={loadOlderReportsError}
                          endContent={(
                            <Button
                              label="Retry"
                              variant="secondary"
                              isDisabled={loadingOlderReports}
                              onClick={onRetryDetail}
                            />
                          )}
                        />
                      )}

                      {(reportPage > 1 || details.nextBeforeRevision != null) && (
                        <Pagination
                          variant="none"
                          label="Report history pages"
                          page={reportPage}
                          hasMore={details.nextBeforeRevision != null}
                          isDisabled={loadingOlderReports}
                          onChange={onReportPageChange}
                        />
                      )}
                    </VStack>
                  </Region>
                </VStack>
              )}

              {effectiveTab === "remediation" && showRemediationTab && (
                <FindingRemediationSection
                  key={details.id}
                  findingId={details.id}
                  isResolved={status === "resolved"}
                  access={access}
                  onAccessChange={onAccessChange}
                />
              )}

              {effectiveTab === "details" && (
                <VStack gap={6}>
                  <Region title="Scope" level={2}>
                    <WrittenText as="p">{details.scope}</WrittenText>
                  </Region>

                  <Divider />

                  <Region title="Report receipts" headingId="finding-report-receipts-heading" level={2}>
                    {details.reports.length === 0 ? (
                      <Text color="secondary">No report receipts recorded yet.</Text>
                    ) : (
                      <VStack gap={6} paddingBlockStart={2}>
                        {details.reports.map((report, index) => (
                          <VStack key={report.id} gap={6}>
                            {index > 0 && <Divider />}
                            <ReportReceipt report={report} narrow={narrow} />
                          </VStack>
                        ))}
                      </VStack>
                    )}
                  </Region>
                </VStack>
              )}
            </VStack>
          </LayoutContent>
        )}
      />
    </VStack>
  );
}
