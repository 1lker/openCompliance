import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { TabCount } from "../ui/layout/TabCount";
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
import { useMemberPeople } from "../people/useMemberPeople";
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
import { personName, personStatus, type PersonRecord } from "../ui/Person";
import { ReferenceText } from "../ui/ReferenceText";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { WrittenText } from "../ui/WrittenText";
import { Pager, EmptyState as OcEmptyState, RecordNotFound } from "../ui/states";
import { FindingRecordSkeleton } from "./FindingsFeedback";
import { FindingOutcome } from "./FindingOutcome";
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
        <Trans ns="incidents-actions-registers" i18nKey="memberName" components={{ person: <bdi>{translate("unknownMember")}</bdi> }} />
        {member === viewer.memberId ? ` (${translate("you")})` : ""}
      </>
    );
  }
  const displayName = resolved.displayName.trim();
  const name = personName(resolved);
  const details = [
    resolved.id === viewer.memberId ? translate("you") : null,
    personStatus(resolved),
    !displayName ? resolved.id : null,
  ].filter((part): part is string => Boolean(part));
  return (
    <>
      <Trans ns="incidents-actions-registers" i18nKey="memberName" components={{ person: <bdi>{name}</bdi> }} />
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
  const { t } = useTranslation("incidents-actions-registers");
  return (
    <TimelineEntry
      title={t("revision", { revisionNumber: formatCount(report.revisionNumber) })}
      status={<RegisterLifecycle kind="finding" state={report.outcome} />}
      meta={[
        <Fragment key="by">{recorder}</Fragment>,
        <Fragment key="assessed"><Trans ns="incidents-actions-registers" i18nKey="assessed" components={{ date: <DateText value={report.assessedOn} /> }} /></Fragment>,
        report.file ? (
          <Fragment key="file">
            <Link href={reportFileHref(report.findingId, report.id)} download>
              <bdi>{report.file.fileName}</bdi>
            </Link>
            {` (${formatBytes(report.file.sizeBytes)})`}
          </Fragment>
        ) : (
          <ReferenceText key="reference" value={report.documentReference} plain={<bdi>{report.documentReference}</bdi>} />
        ),
      ]}
    >
      <WrittenText as="p">{report.summary}</WrittenText>
    </TimelineEntry>
  );
}

/** Technical receipt for one report revision, shown only in the Details tab (DESIGN.md Identifiers). */
function ReportReceipt({ report }: { report: Report }) {
  const { t } = useTranslation("incidents-actions-registers");
  const { file } = report;
  return (
    <ContentStack>
      <Heading level={3}>{t("revision", { revisionNumber: formatCount(report.revisionNumber) })}</Heading>
      <Facts placement="peek">
        <MetadataListItem label={t("recorded")}>
          <DateText value={report.recordedAt} withTime />
        </MetadataListItem>
        <MetadataListItem label={t("reportDocument")}>
          {file ? (
            <TightStack>
              <Link href={reportFileHref(report.findingId, report.id)} download>
                <bdi>{file.fileName}</bdi>
              </Link>
              <InlineFacts
                items={[
                  formatBytes(file.sizeBytes),
                  <><Trans ns="incidents-actions-registers" i18nKey="uploaded" components={{ date: <DateText value={file.uploadedAt} /> }} /></>,
                ]}
              />
            </TightStack>
          ) : (
            <TightStack>
              <ReferenceOnly />
              <Text type="supporting" color="secondary">
                <Trans ns="incidents-actions-registers" i18nKey="documentReferenceValue" components={{ reference: <ReferenceText value={report.documentReference} type="supporting" plain={<bdi>{report.documentReference}</bdi>} /> }} />
              </Text>
            </TightStack>
          )}
        </MetadataListItem>
        <MetadataListItem label={t("revisionFingerprint")}>
          <Identifier value={file ? file.digest : report.documentDigest} label={t("revisionFingerprintLabel")} />
        </MetadataListItem>
        <MetadataListItem label={t("reportID")}>
          <Identifier value={report.id} label={t("reportIdLabel")} />
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );
}

/**
 * Full finding record page built on the shared `Page type="record"` frame (a 1200 px column, its facts in the
 * Properties panel, pill `TabList` tabs, and sections on muted bands).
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
  const { t } = useTranslation("incidents-actions-registers");
  const people = useMemberPeople(access);
  const host = usePageHostContext();
  const { state: roster } = useExampleRoster(true);
  const ready = detailState.kind === "ready";
  useOwnPageHeader(true);
  useRecordTitle(ready ? detailState.details.title : undefined);
  const { tabId, panelId } = useTabPanelIds<FindingsTab>();

  const crumbs = (
    <Breadcrumbs label={t("findingNavigation")}>
      <BreadcrumbItem href={listHref}>{t("externalFindings")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{ready ? detailState.details.title : t("finding")}</BreadcrumbItem>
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
      <Page id="finding-detail" type="record" title={t("finding")} breadcrumbs={crumbs} overlays={overlays}>
        <RecordNotFound
          title={t("findingUnavailable")}
          description={t("thisFindingCouldNotBeFoundOr")}
          back={{ href: listHref, label: t("backToFindings") }}
        />
      </Page>
    );
  }

  if (detailState.kind === "error") {
    return (
      <Page id="finding-detail" type="record" title={t("finding")} breadcrumbs={crumbs} overlays={overlays}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("couldNotLoadFindingDetails")}
          description={t("theFindingAndItsReportHistoryCould")}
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
    ? t("showingOnPage", { length: formatCount(details.reports.length), reportPage: formatCount(reportPage) })
    : undefined;

  const tabs = (
    <TabList
      role="tablist"
      value={effectiveTab}
      onChange={(value) => onTabChange(value as FindingsTab)}
      hasDivider={false}
      aria-label={t("findingSections")}
    >
      <Tab
        id={tabId("reports")}
        panelId={panelId("reports")}
        value="reports"
        label={t("reports")}
        endContent={<TabCount value={latestReport?.revisionNumber ?? details.reports.length} />}
      />
      {showRemediationTab && (
        <Tab id={tabId("remediation")} panelId={panelId("remediation")} value="remediation" label={t("remediation")} />
      )}
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label={t("details")} />
    </TabList>
  );

  const facts = (
    <Facts placement="page">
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
    </Facts>
  );

  return (
    <Page
      id="finding-detail"
      type="record"
      breadcrumbs={crumbs}
      title={details.title}
      status={<RegisterLifecycle kind="finding" state={status} />}
      headingRef={detailHeadingRef}
      primaryAction={isTester ? (
        <Button
          label={reportFormProps.isRetest ? t("recordRetest") : t("recordOriginalReport")}
          variant="primary"
          onClick={() => reportFormProps.onOpenChange(true)}
        />
      ) : remediation.primary}
      secondaryActions={onEdit ? <Button label={t("editFinding")} variant="secondary" onClick={onEdit} /> : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(effectiveTab), labelledBy: tabId(effectiveTab) }}
      notice={staleBanner}
      plainFacts
      leadFacts={[t("assignedTester"), t("remediationOwner")]}
      facts={facts}
      overlays={overlays}
    >
      {effectiveTab === "reports" && (
        <>
          <FindingOutcome
            status={status}
            isTester={isTester}
            waitsForRetest={details.waitsForRetest}
            latestReport={latestReport ?? (reportPage === 1 ? details.reports[0] : undefined)}
            remediation={remediation}
          />
          <Region
            title={t("reportHistory")}
            headingId="report-history-heading"
            level={2}
            meta={reportHistoryMeta}
            actions={canRecordRegression ? <RecordRegression key={details.id} access={access} previous={details} /> : undefined}
          >
            {details.reports.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title={t("noReportsRecordedYet")}
                description={isTester
                  ? t("recordTheOriginalReportToBeginThe")
                  : t("waitingForTheAssignedTesterToRecord")}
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
                label={t("reportHistoryPages")}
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
            <Region title={t("relatedFindings")} headingId="related-findings-heading" level={2}>
              <DividerRows kind="log" aria-labelledby="related-findings-heading">
                {details.recurrences.map((link) => (
                  <TimelineEntry
                    key={link.id}
                    title={link.earlier ? t("regressionOfEarlierFinding") : t("recurredInALaterFinding")}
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
          <Region title={t("scope")} headingId="finding-scope-heading" level={2}>
            <WrittenText as="p">{details.scope}</WrittenText>
          </Region>
        </>
      )}

      {effectiveTab === "remediation" && showRemediationTab && (
        <FindingRemediationSection remediation={remediation} access={access} />
      )}

      {effectiveTab === "details" && (
        <>
          <Region title={t("reportReceipts")} headingId="finding-report-receipts-heading" level={2}>
            {details.reports.length === 0 ? (
              <OcEmptyState variant="first-use">{t("noReportReceiptsRecordedYet")}</OcEmptyState>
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
