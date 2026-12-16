import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type ReactNode, type Ref } from "react";
import type { WorkspaceAccess } from "../api";
import { meets } from "../workspace-session/capabilities";
import { hrefForViewSearch } from "../routes/paths";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { formatBytes } from "../evidence-documents/transport";
import { useExampleRoster } from "../example-roles/useExampleRoster";
import { SIGNED_IN_PERSON_LABEL, useMemberPeople } from "../people/useMemberPeople";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  DividerRows,
  Facts,
  InlineFacts,
  Page,
  PageFailure,
  Region,
  TightStack,
  TimelineEntry,
  useTabPanelIds,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { personName, personStatus, UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { Pager } from "../ui/states";
import { FindingRecordSkeleton } from "./FindingsFeedback";
import { FindingRemediationSection } from "./FindingRemediationSection";
import { RecordRegression } from "./RecordRegression";
import { buildFindingsRouteSearch, findingStatus, type DetailState, type FindingsTab } from "./helpers";
import type { RecordReportDrawerProps } from "./RecordReportDrawer";
import { EXTERNAL_FINDINGS_PAGE_SIZE, reportFileHref, type Report } from "./transport";
import type { FindingRemediation } from "./useFindingRemediation";
import { TextLink } from "../ui/layout/TextLink";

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
      {details.length > 0 && <> ({details.join(", ")})</>}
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
  overlays?: ReactNode;
  reportFormProps: RecordReportDrawerProps;
  /** The finding's remediation: its state's primary step leads the header for program management. */
  remediation: FindingRemediation;
  /** Opens Edit finding; absent for a member who may not edit it. */
  onEdit?: () => void;
  onTabChange: (tab: FindingsTab) => void;
  onRetryDetail: () => void;
  onReportPageChange: (targetPage: number) => void;
}

/**
 * Three-layer Report history row (DESIGN-GATE check 5), drawn by the shared `TimelineEntry`:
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
    <TimelineEntry
      title={`Revision ${report.revisionNumber}`}
      status={<LifecycleText kind="finding" state={report.outcome} />}
      meta={[
        <Fragment key="by">{recorder}</Fragment>,
        <Fragment key="assessed">Assessed <DateText value={report.assessedOn} /></Fragment>,
        report.file ? (
          <Fragment key="file">
            <Link href={reportFileHref(report.findingId, report.id)} download>
              <bdi>{report.file.fileName}</bdi>
            </Link>
            {` (${formatBytes(report.file.sizeBytes)})`}
          </Fragment>
        ) : (
          <bdi key="reference">{report.documentReference}</bdi>
        ),
      ]}
    >
      <WrittenText as="p">{report.summary}</WrittenText>
    </TimelineEntry>
  );
}

/** Technical receipt for one report revision, shown only in the Details tab (DESIGN.md Identifiers). */
function ReportReceipt({ report }: { report: Report }) {
  const { file } = report;
  return (
    <ContentStack>
      <Heading level={3}>Revision {report.revisionNumber}</Heading>
      <Facts placement="peek">
        <MetadataListItem label="Recorded">
          <DateText value={report.recordedAt} withTime />
        </MetadataListItem>
        <MetadataListItem label="Report document">
          {file ? (
            <TightStack>
              <Link href={reportFileHref(report.findingId, report.id)} download>
                <bdi>{file.fileName}</bdi>
              </Link>
              <InlineFacts
                items={[
                  formatBytes(file.sizeBytes),
                  <>Uploaded <DateText value={file.uploadedAt} /></>,
                ]}
              />
            </TightStack>
          ) : (
            <TightStack>
              <ReferenceOnly />
              <Text type="supporting" color="secondary">
                Custodian reference: <bdi>{report.documentReference}</bdi>
              </Text>
            </TightStack>
          )}
        </MetadataListItem>
        <MetadataListItem label="Revision fingerprint">
          <Identifier value={file ? file.digest : report.documentDigest} label="revision fingerprint" />
        </MetadataListItem>
        <MetadataListItem label="Report ID">
          <Identifier value={report.id} label="report ID" />
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );
}

/**
 * Full finding record page built on the shared `Page type="record"` frame (capped 960 px column,
 * unframed multi-column vertical facts, `TabList`, and divider-separated regions).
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
  overlays,
  reportFormProps,
  remediation,
  onEdit,
  onTabChange,
  onRetryDetail,
  onReportPageChange,
}: FindingDetailSheetProps) {
  const people = useMemberPeople(access);
  const host = usePageHostContext();
  const { state: roster } = useExampleRoster(true);
  const ready = detailState.kind === "ready";
  useOwnPageHeader(true);
  useRecordTitle(ready ? detailState.details.title : undefined);
  const { tabId, panelId } = useTabPanelIds<FindingsTab>();

  const crumbs = (
    <Breadcrumbs label="Finding navigation">
      <BreadcrumbItem href={listHref}>External findings</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{ready ? detailState.details.title : "Finding"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailState.kind === "loading") {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack id="finding-detail">
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs}
          />
          <FindingRecordSkeleton />
        </ContentStack>
      </Page>
    );
  }

  if (detailState.kind === "unavailable") {
    return (
      <Page id="finding-detail" type="record" title="Finding" breadcrumbs={crumbs} overlays={overlays}>
        <EmptyState
          title="Finding unavailable"
          description="This finding could not be found or you do not have access to it."
          headingLevel={2}
          actions={<Button label="Back to findings" variant="secondary" href={listHref} />}
        />
      </Page>
    );
  }

  if (detailState.kind === "error") {
    return (
      <Page id="finding-detail" type="record" title="Finding" breadcrumbs={crumbs} overlays={overlays}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load finding details"
          description="The finding and its report history could not be retrieved. Try again."
          onRetry={onRetryDetail}
        />
      </Page>
    );
  }

  if (!ready) {
    return null;
  }

  const { details, latestReport } = detailState;
  const showRemediationTab = isOperator && access.workspaceId !== "demo";
  const effectiveTab: FindingsTab = activeTab === "remediation" && !showRemediationTab ? "reports" : activeTab;
  const status = findingStatus(details, latestReport ? [latestReport] : details.reports);
  const verifiedAt = remediation.task?.verifiedAt;
  const canRecordRegression = Boolean(onEdit && meets(access, "program_management:workspace") && !detailState.stale && (status === "resolved"
    || (remediation.isVerified && verifiedAt && (!latestReport || Date.parse(verifiedAt) >= Date.parse(latestReport.recordedAt)))));
  const hasMultipleReportPages = reportPage > 1 || details.nextBeforeRevision != null;
  const reportHistoryMeta = hasMultipleReportPages
    ? `Showing ${details.reports.length} on page ${reportPage}`
    : undefined;

  const tabs = (
    <TabList
      role="tablist"
      value={effectiveTab}
      onChange={(value) => onTabChange(value as FindingsTab)}
      hasDivider={false}
      aria-label="Finding sections"
    >
      <Tab
        id={tabId("reports")}
        panelId={panelId("reports")}
        value="reports"
        label="Reports"
        endContent={hasMultipleReportPages
          ? undefined
          : <Text type="supporting" hasTabularNumbers>{details.reports.length}</Text>}
      />
      {showRemediationTab && (
        <Tab id={tabId("remediation")} panelId={panelId("remediation")} value="remediation" label="Remediation" />
      )}
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label="Details" />
    </TabList>
  );

  const facts = (
    <Facts placement="page">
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
  );

  return (
    <Page
      id="finding-detail"
      type="record"
      breadcrumbs={crumbs}
      title={details.title}
      status={<LifecycleText kind="finding" state={status} />}
      headingRef={detailHeadingRef}
      primaryAction={isTester ? (
        <Button
          label={reportFormProps.isRetest ? "Record retest" : "Record original report"}
          variant="primary"
          onClick={() => reportFormProps.onOpenChange(true)}
        />
      ) : remediation.primary}
      secondaryActions={onEdit ? <Button label="Edit finding" variant="secondary" onClick={onEdit} /> : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(effectiveTab), labelledBy: tabId(effectiveTab) }}
      notice={staleBanner}
      facts={facts}
      overlays={overlays}
    >
      {effectiveTab === "reports" && (
        <>
          <Region
            title="Report history"
            headingId="report-history-heading"
            level={2}
            meta={reportHistoryMeta}
            actions={canRecordRegression ? <RecordRegression key={details.id} access={access} previous={details} /> : undefined}
          >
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
              <DividerRows kind="log" aria-labelledby="report-history-heading">
                {details.reports.map((report) => (
                  <ReportHistoryRow
                    key={report.id}
                    report={report}
                    recorder={recorderFact(report.recordedBy ?? report.recordedByMemberId, access, roster)}
                  />
                ))}
              </DividerRows>
            )}

            {loadOlderReportsError && (
              <PageFailure
                kind="load"
                title={loadOlderReportsError}
                isRetrying={loadingOlderReports}
                onRetry={onRetryDetail}
              />
            )}

            {(reportPage > 1 || details.nextBeforeRevision != null) && (
              <Pager
                label="Report history pages"
                page={reportPage}
                pageSize={EXTERNAL_FINDINGS_PAGE_SIZE}
                itemCount={details.reports.length}
                hasMore={details.nextBeforeRevision != null}
                isDisabled={loadingOlderReports}
                onChange={onReportPageChange}
              />
            )}
          </Region>

          {details.recurrences && details.recurrences.length > 0 && (
            <Region title="Related findings" headingId="related-findings-heading" level={2}>
              <DividerRows kind="log" aria-labelledby="related-findings-heading">
                {details.recurrences.map((link) => (
                  <TimelineEntry
                    key={link.id}
                    title={link.earlier ? "Regression of earlier finding" : "Recurred in a later finding"}
                    meta={[<DateText key="date" value={link.recordedAt} withTime />]}
                  >
                    <TextLink href={hrefForViewSearch(buildFindingsRouteSearch({ findingId: link.id }))}>
                      <bdi>{link.title}</bdi>
                    </TextLink>
                  </TimelineEntry>
                ))}
              </DividerRows>
            </Region>
          )}
          <Region title="Scope" headingId="finding-scope-heading" level={2}>
            <WrittenText as="p">{details.scope}</WrittenText>
          </Region>
        </>
      )}

      {effectiveTab === "remediation" && showRemediationTab && (
        <FindingRemediationSection remediation={remediation} access={access} />
      )}

      {effectiveTab === "details" && (
        <>
          <Region title="Report receipts" headingId="finding-report-receipts-heading" level={2}>
            {details.reports.length === 0 ? (
              <Text color="secondary">No report receipts recorded yet.</Text>
            ) : (
              <DividerRows>
                {details.reports.map((report) => (
                  <ReportReceipt key={report.id} report={report} />
                ))}
              </DividerRows>
            )}
          </Region>
        </>
      )}
    </Page>
  );
}
