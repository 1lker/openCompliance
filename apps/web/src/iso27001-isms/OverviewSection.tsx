import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { readinessWords } from "../framework-packs/Readiness";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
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

  const readinessValue = !packActivated || !readiness
    ? "Pack not active"
    : readinessWords(readiness.figure, "long");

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
            <Link href={workspaceHref("engagements", { engagement: row.engagementId })} hasUnderline>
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
                <Link href={workspaceHref("engagements", { engagement: row.engagementId })} hasUnderline>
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
            <Text hasTabularNumbers>{readinessValue}</Text>
            {packActivated && readiness && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                Clauses 4–10: {readiness.clausesSummary.met} of {clausesApplicable} met · Annex A: {readiness.annexASummary.met} of {annexAApplicable} met
              </Text>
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
        <Region
          title="Activate ISO/IEC 27001:2022 framework pack"
          description="Activating the shipped framework pack turns on Clauses 4–10 and Annex A readiness counts across the workspace."
        >
          <EmptyState
            headingLevel={3}
            title="ISO/IEC 27001:2022 is not active yet"
            description="Open Frameworks to activate ISO/IEC 27001:2022 and adopt starter controls mapped to all 93 Annex A controls."
            actions={(
              <InlineFacts tone="body">
                <InlineFact>
                  <Link href={workspaceHref("frameworks")} hasUnderline>
                    Open Frameworks
                  </Link>
                </InlineFact>
                <InlineFact>
                  <Link
                    href={iso27001Href({ section: "soa" })}
                    hasUnderline
                    onClick={(event) => {
                      if (!isPlainLinkClick(event)) return;
                      event.preventDefault();
                      onNavigate({ section: "soa" });
                    }}
                  >
                    Open Statement of Applicability
                  </Link>
                </InlineFact>
              </InlineFacts>
            )}
          />
        </Region>
      )}

      {reviewerDispositions.length > 0 && (
        <Region
          title="External reviewer dispositions"
          description="External auditor judgements recorded in audit engagements are tracked separately from the organisation's own readiness and approval statuses."
        >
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
