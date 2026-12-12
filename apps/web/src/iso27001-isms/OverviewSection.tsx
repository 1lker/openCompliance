import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
  Actions,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { personName } from "../ui/personName";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { DispositionText } from "../ui/status/DispositionText";
import { assuranceTypeLabel, REVIEWER_TARGET_KIND_LABELS } from "./labels";
import { iso27001Href, type Iso27001Route } from "./route";
import type { Iso27001IsmsReadinessResponse, IsmsReviewerDisposition } from "./transport";

export default function OverviewSection({
  data,
  onNavigate,
}: {
  data: Iso27001IsmsReadinessResponse;
  onNavigate: (next: Partial<Iso27001Route>) => void;
}) {
  const { packActivated, readiness, soaSummary, riskSummary, gaps, reviewerDispositions } = data;
  const hasSoa = Boolean(soaSummary.latestApproved || soaSummary.activeDraft);
  const gapsNeedSoaSetup = !hasSoa && gaps.length === 0;

  const readinessFigure = packActivated && readiness ? readiness.figure : undefined;
  const readinessLead = !readinessFigure
    ? "Pack not active"
    : readinessFigure.percent === null || readinessFigure.percent === undefined
      ? "No requirement applies"
      : `${readinessFigure.percent}% ready`;
  const readinessCountLine = readinessFigure && readinessFigure.percent !== null && readinessFigure.percent !== undefined
    ? `${readinessFigure.met} of ${readinessFigure.applicable} requirements met`
    : undefined;
  const readinessDueSoonLine = readinessFigure && readinessFigure.dueSoon > 0
    ? `${readinessFigure.dueSoon} due soon`
    : undefined;

  const clausesApplicable = readiness ? readiness.clausesSummary.total - readiness.clausesSummary.notApplicable : 0;
  const annexAApplicable = readiness ? readiness.annexASummary.total - readiness.annexASummary.notApplicable : 0;

  const soaFactValue = soaSummary.latestApproved ? (
    <TightStack>
      <Text hasTabularNumbers>Approved v{soaSummary.latestApproved.versionNumber}</Text>
      {soaSummary.latestApproved.approvedAt && (
        <Text type="supporting" color="secondary">
          <DateText value={soaSummary.latestApproved.approvedAt} />
        </Text>
      )}
    </TightStack>
  ) : soaSummary.activeDraft ? (
    <Text color="secondary">Draft v{soaSummary.activeDraft.versionNumber} in progress</Text>
  ) : (
    <Text color="secondary">Not started</Text>
  );

  const dispositionColumns: TableColumn<IsmsReviewerDisposition>[] = [
    {
      key: "target",
      header: "Reviewed record",
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines
          lead={row.targetTitle || REVIEWER_TARGET_KIND_LABELS[row.targetKind]}
          supporting={REVIEWER_TARGET_KIND_LABELS[row.targetKind]}
          body={row.rationale ?? undefined}
        />
      ),
    },
    {
      key: "disposition",
      header: "Reviewer disposition",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <DispositionText disposition={row.disposition} reviewer={personName(row.reviewer)} />
          <Text type="supporting" color="secondary">
            <DateText value={row.recordedAt} withTime />
          </Text>
        </TightStack>
      ),
    },
    {
      key: "engagement",
      header: "Audit engagement",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link href={workspaceHref("engagements", { engagement: row.engagementId })} color="inherit">
              {row.engagementTitle}
            </Link>
          )}
          supporting={assuranceTypeLabel(row.assuranceType)}
        />
      ),
    },
  ];

  const narrowDispositionColumns: TableColumn<IsmsReviewerDisposition>[] = [
    {
      key: "target",
      header: "Reviewed record",
      renderCell: (row) => (
        <ItemLines
          lead={row.targetTitle || REVIEWER_TARGET_KIND_LABELS[row.targetKind]}
          supporting={(
            <InlineFacts>
              <InlineFact>
                <DispositionText disposition={row.disposition} reviewer={personName(row.reviewer)} />
              </InlineFact>
              <InlineFact>
                <Link href={workspaceHref("engagements", { engagement: row.engagementId })} color="inherit">
                  {row.engagementTitle}
                </Link>
              </InlineFact>
            </InlineFacts>
          )}
          body={row.rationale ?? undefined}
        />
      ),
    },
  ];

  return (
    <>
      <Facts placement="page" aria-label="ISO 27001 ISMS summary">
        <MetadataListItem label="ISO 27001 readiness">
          <TightStack>
            <Text hasTabularNumbers>{readinessLead}</Text>
            {readinessCountLine && (
              <Text type="supporting" color="secondary" hasTabularNumbers>{readinessCountLine}</Text>
            )}
            {readinessDueSoonLine && (
              <Text type="supporting" color="secondary" hasTabularNumbers>{readinessDueSoonLine}</Text>
            )}
            {packActivated && readiness && (
              <>
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  Clauses 4–10: {readiness.clausesSummary.met} of {clausesApplicable} met
                </Text>
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  Annex A: {readiness.annexASummary.met} of {annexAApplicable} met
                </Text>
              </>
            )}
          </TightStack>
        </MetadataListItem>
        {packActivated && readiness && readiness.evidenceNotDefinedCount > 0 && (
          <MetadataListItem label="Evidence not defined">
            <Text hasTabularNumbers>{readiness.evidenceNotDefinedCount}</Text>
          </MetadataListItem>
        )}
        <MetadataListItem label="Statement of Applicability">
          {soaFactValue}
        </MetadataListItem>
        <MetadataListItem label="Risk snapshots">
          <TightStack>
            <Text hasTabularNumbers>{riskSummary.snapshotCount}</Text>
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {riskSummary.totalRisks} {riskSummary.totalRisks === 1 ? "live risk" : "live risks"}
            </Text>
          </TightStack>
        </MetadataListItem>
        <MetadataListItem label="Open ISMS gaps">
          {gapsNeedSoaSetup ? (
            <Text color="secondary">Setup needed</Text>
          ) : (
            <TightStack>
              <Text hasTabularNumbers>{gaps.length}</Text>
              <Text type="supporting" color="secondary">Annex A, policies and risks</Text>
            </TightStack>
          )}
        </MetadataListItem>
      </Facts>

      {!packActivated && (
        <Region title="Activate ISO/IEC 27001:2022 framework pack">
          <EmptyState
            headingLevel={3}
            title="ISO/IEC 27001:2022 is not active yet"
            description="Open Frameworks to activate ISO/IEC 27001:2022 and adopt starter controls mapped to Annex A."
            actions={(
              <Actions>
                <Button label="Open Frameworks" variant="primary" href={workspaceHref("frameworks")} />
                <Button
                  label="Open Statement of Applicability"
                  variant="secondary"
                  href={iso27001Href({ section: "soa" })}
                  onClick={(event) => {
                    if (!isPlainLinkClick(event)) return;
                    event.preventDefault();
                    onNavigate({ section: "soa" });
                  }}
                />
              </Actions>
            )}
          />
        </Region>
      )}

      {reviewerDispositions.length > 0 && (
        <Region title="External reviewer dispositions">
          <RegisterTable<IsmsReviewerDisposition>
            kind="records"
            aria-label="External reviewer dispositions"
            data={reviewerDispositions}
            idKey={(row) => `${row.engagementId}:${row.targetKind}:${row.targetId}`}
            columns={dispositionColumns}
            narrowColumns={narrowDispositionColumns}
          />
        </Region>
      )}
    </>
  );
}
