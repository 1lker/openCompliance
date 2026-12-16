import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Fragment } from "react";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
  Actions,
  EmptyState,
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
import type { Iso27001IsmsReadinessResponse, IsmsGap, IsmsReviewerDisposition, RequirementSubsetSummary } from "./transport";

/** A problem count is a fact only when there is a problem: `0 overdue` is left out, not printed. */
function problem(count: number, text: string): string | false {
  return count > 0 && `${count} ${text}`;
}

/** Where the open gaps are, largest group first: `3 in Annex A · 2 in risks`, at most the two largest groups. */
function gapGroupFacts(gaps: readonly IsmsGap[]): readonly [string] | readonly [string, string] | undefined {
  const groups = new Map<string, number>();
  for (const gap of gaps) {
    const group = gap.kind.startsWith("annex_a_") ? "in Annex A" : gap.kind === "required_policy_not_in_force" ? "in policies" : "in risks";
    groups.set(group, (groups.get(group) ?? 0) + 1);
  }
  const [first, second] = [...groups].sort((a, b) => b[1] - a[1]).map(([group, count]) => `${count} ${group}`);
  if (first === undefined) return undefined;
  return second === undefined ? [first] : [first, second];
}

/** The requirements of one part of the standard met, as a count of the applicable ones over a bar of them. */
function SubsetTile({ label, summary, href }: { label: string; summary: RequirementSubsetSummary; href: string }) {
  const applicable = summary.total - summary.notApplicable;
  return (
    <StatTile
      label={label}
      value={summary.met}
      unit={`of ${applicable} met`}
      progress={{ label: `${label} met`, value: summary.met, max: Math.max(applicable, 1) }}
      href={href}
      linkLabel={`${label}, ${summary.met} of ${applicable} met`}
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
  const readinessLabel = "ISO 27001 readiness";
  const readinessTile = !readinessFigure || readinessFigure.percent === null || readinessFigure.percent === undefined ? (
    <StatTile
      label={readinessLabel}
      value={<Text color="secondary">{readinessFigure ? "No requirement applies" : "Pack not active"}</Text>}
    />
  ) : (
    <StatTile
      label={readinessLabel}
      value={`${readinessFigure.percent}%`}
      unit={`${readinessFigure.met} of ${readinessFigure.applicable} met`}
      progress={{ label: "Readiness", value: readinessFigure.met, max: Math.max(readinessFigure.applicable, 1) }}
    />
  );

  const countTiles = [
    { label: "Due soon", count: readinessFigure?.dueSoon ?? 0, unit: "requirements" },
    { label: "Evidence not defined", count: activeReadiness?.evidenceNotDefinedCount ?? 0, unit: "mapped controls" },
  ].filter(({ count }) => count > 0);
  // Six tiles fill two rows of three. One more would sit alone beside empty cells, so it takes the whole row as Home's
  // "Next audit" does. A pack that is not active shows four tiles, two by two, so the last row is never one tile.
  const countsLoneTile = countTiles.length === 1;

  const soaHref = iso27001Href({ section: "soa" });
  const approvedSoa = soaSummary.latestApproved;
  const soaTile = approvedSoa ? (
    <StatTile
      label="Statement of Applicability"
      value="Approved"
      unit={`v${approvedSoa.versionNumber}`}
      facts={approvedSoa.approvedAt ? [<DateText key="approved" value={approvedSoa.approvedAt} />] : undefined}
      href={soaHref}
      linkLabel={`Statement of Applicability, approved version ${approvedSoa.versionNumber}`}
    />
  ) : (
    <StatTile
      label="Statement of Applicability"
      value={(
        <Text color="secondary">
          {soaSummary.activeDraft ? `Draft v${soaSummary.activeDraft.versionNumber} in progress` : "Not started"}
        </Text>
      )}
      href={soaHref}
      linkLabel={`Statement of Applicability, ${soaSummary.activeDraft ? "draft in progress" : "not started"}`}
    />
  );

  // The risks an ISMS owner acts on: those without treatment, then acceptances nobody approved and late treatment
  // items; the latest frozen assessment is the dated record an auditor asks for. A count of snapshots answers nothing.
  const latestSnapshot = riskSummary.latestSnapshot;
  const risksTile = (
    <StatTile
      label="Risk treatment"
      value={riskSummary.untreatedCount}
      unit={`of ${riskSummary.totalRisks} untreated`}
      facts={[
        problem(riskSummary.acceptedWithoutApprovalCount, "accepted without approval")
          || problem(riskSummary.overdueTreatmentItemCount, "treatment items overdue"),
        latestSnapshot
          ? <Fragment key="snapshot">Snapshot <DateText value={latestSnapshot.capturedOn} /></Fragment>
          : "No snapshot yet",
      ]}
      href={iso27001Href({ section: "risks" })}
      linkLabel={`Risk treatment, ${riskSummary.untreatedCount} of ${riskSummary.totalRisks} risks untreated`}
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
        {activeReadiness && (
          <SubsetTile label="Clauses 4–10" summary={activeReadiness.clausesSummary} href={iso27001Href({ section: "clauses" })} />
        )}
        {activeReadiness && (
          <SubsetTile label="Annex A" summary={activeReadiness.annexASummary} href={soaHref} />
        )}
        {soaTile}
        {risksTile}
        {gapsNeedSoaSetup ? (
          <StatTile label="Open ISMS gaps" value={<Text color="secondary">Setup needed</Text>} />
        ) : (
          <StatTile
            label="Open ISMS gaps"
            value={gaps.length}
            facts={gapGroupFacts(gaps)}
            href={iso27001Href({ section: "gaps" })}
            linkLabel={`Open ISMS gaps, ${gaps.length}`}
          />
        )}
        {countTiles.map(({ label, count, unit }) => {
          const tile = { label, value: count, unit };
          return countsLoneTile
            ? <WideTile key={label} label={label} value={`${count} ${unit}`} />
            : <StatTile key={label} {...tile} />;
        })}
      </TileGrid>

      {!packActivated && (
        <Region title="Activate ISO/IEC 27001:2022 framework pack">
          <EmptyState
            variant="first-use"
            hint="Open Frameworks to activate ISO/IEC 27001:2022 and adopt starter controls mapped to Annex A."
            action={(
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
          >
            ISO/IEC 27001:2022 is not active yet
          </EmptyState>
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
