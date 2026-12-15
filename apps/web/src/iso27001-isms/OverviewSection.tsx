import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { readinessFigureFacts } from "../framework-packs/Readiness";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
  Actions,
  InlineFact,
  InlineFacts,
  ItemLines,
  Region,
  RegisterTable,
  StatTile,
  TightStack,
  TileGrid,
  WideTile,
} from "../ui/layout";
import { personName } from "../ui/personName";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { DispositionText } from "../ui/status/DispositionText";
import { assuranceTypeLabel, REVIEWER_TARGET_KIND_LABELS } from "./labels";
import { iso27001Href, type Iso27001Route } from "./route";
import type { Iso27001IsmsReadinessResponse, IsmsReviewerDisposition, RequirementSubsetSummary } from "./transport";

/** A stat tile's small label, as Home's "Next audit" tile writes it. */
function TileLabel({ children }: { children: string }) {
  return <Text type="supporting" color="secondary">{children}</Text>;
}

/** The requirements of one part of the standard met, as a bar of the applicable ones. */
function SubsetTile({ label, summary }: { label: string; summary: RequirementSubsetSummary }) {
  const applicable = summary.total - summary.notApplicable;
  return (
    <StatTile
      label={<TileLabel>{label}</TileLabel>}
      progress={{ label: `${label} met`, value: summary.met, max: Math.max(applicable, 1), isLabelHidden: true }}
      facts={[<Text key="met" type="supporting" color="secondary" hasTabularNumbers>{`${summary.met} of ${applicable} met`}</Text>]}
    />
  );
}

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

  const activeReadiness = packActivated ? readiness : null;
  const readinessFigure = activeReadiness?.figure;
  const readinessLabel = <TileLabel>ISO 27001 readiness</TileLabel>;
  const readinessTile = !readinessFigure || readinessFigure.percent === null || readinessFigure.percent === undefined ? (
    <StatTile
      label={readinessLabel}
      value={<Text color="secondary">{readinessFigure ? "No requirement applies" : "Pack not active"}</Text>}
    />
  ) : (
    <StatTile
      label={readinessLabel}
      progress={{ label: "Readiness", value: readinessFigure.met, max: Math.max(readinessFigure.applicable, 1), isLabelHidden: true }}
      facts={readinessFigureFacts(readinessFigure)}
    />
  );

  const countTiles = [
    { label: "Due soon", count: readinessFigure?.dueSoon ?? 0 },
    { label: "Evidence not defined", count: activeReadiness?.evidenceNotDefinedCount ?? 0 },
  ].filter(({ count }) => count > 0);
  // Six tiles fill two rows of three. One more would sit alone beside empty cells, so it takes the whole row as Home's
  // "Next audit" does. A pack that is not active shows four tiles, two by two, so the last row is never one tile.
  const countsLoneTile = countTiles.length === 1;

  const approvedSoa = soaSummary.latestApproved;
  const soaTile = approvedSoa ? (
    <StatTile
      label={<TileLabel>Statement of Applicability</TileLabel>}
      value={<Text hasTabularNumbers>Approved v{approvedSoa.versionNumber}</Text>}
      facts={approvedSoa.approvedAt
        ? [<Text key="approved" type="supporting" color="secondary"><DateText value={approvedSoa.approvedAt} /></Text>]
        : undefined}
    />
  ) : (
    <StatTile
      label={<TileLabel>Statement of Applicability</TileLabel>}
      value={(
        <Text color="secondary">
          {soaSummary.activeDraft ? `Draft v${soaSummary.activeDraft.versionNumber} in progress` : "Not started"}
        </Text>
      )}
    />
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
      <TileGrid maxColumns={packActivated ? 3 : 2} aria-label="ISO 27001 ISMS summary">
        {readinessTile}
        {activeReadiness && <SubsetTile label="Clauses 4–10" summary={activeReadiness.clausesSummary} />}
        {activeReadiness && <SubsetTile label="Annex A" summary={activeReadiness.annexASummary} />}
        {soaTile}
        <StatTile
          label={<TileLabel>Risk snapshots</TileLabel>}
          value={<Text hasTabularNumbers>{riskSummary.snapshotCount}</Text>}
          facts={[(
            <Text key="risks" type="supporting" color="secondary" hasTabularNumbers>
              {riskSummary.totalRisks} {riskSummary.totalRisks === 1 ? "live risk" : "live risks"}
            </Text>
          )]}
        />
        {gapsNeedSoaSetup ? (
          <StatTile label={<TileLabel>Open ISMS gaps</TileLabel>} value={<Text color="secondary">Setup needed</Text>} />
        ) : (
          <StatTile
            label={<TileLabel>Open ISMS gaps</TileLabel>}
            value={<Text hasTabularNumbers>{gaps.length}</Text>}
            facts={[<Text key="kinds" type="supporting" color="secondary">Annex A, policies and risks</Text>]}
          />
        )}
        {countTiles.map(({ label, count }) => {
          const tile = { label: <TileLabel>{label}</TileLabel>, value: <Text hasTabularNumbers>{count}</Text> };
          return countsLoneTile ? <WideTile key={label} {...tile} /> : <StatTile key={label} {...tile} />;
        })}
      </TileGrid>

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
