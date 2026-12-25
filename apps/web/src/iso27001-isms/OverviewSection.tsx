import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { FrameworkOutcome } from "../framework-packs/FrameworkOutcome";
import { packHref } from "../framework-packs/pack-display";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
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
import { ISO27001_PACK_KEY, iso27001Href, type Iso27001Route } from "./route";
import type { Iso27001IsmsReadinessResponse, IsmsReviewerDisposition } from "./transport";

/** A stat tile's small label, as Home's "Next audit" tile writes it. */
function TileLabel({ children }: { children: string }) {
  return <Text type="supporting" color="secondary">{children}</Text>;
}

export default function OverviewSection({
  data,
  onNavigate,
}: {
  data: Iso27001IsmsReadinessResponse;
  onNavigate: (next: Partial<Iso27001Route>) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const { packActivated, readiness, soaSummary, riskSummary, gaps, reviewerDispositions } = data;
  const hasSoa = Boolean(soaSummary.latestApproved || soaSummary.activeDraft);
  const gapsNeedSoaSetup = !hasSoa && gaps.length === 0;

  const activeReadiness = packActivated ? readiness : null;
  const readinessFigure = activeReadiness?.figure;
  const readinessPanel = readinessFigure ? (
    <FrameworkOutcome figure={readinessFigure} notMetHref={packHref(ISO27001_PACK_KEY, undefined, "requirements")} />
  ) : null;
  const subsetTiles = activeReadiness ? [
    { key: "clauses", name: t("clauses410"), summary: activeReadiness.clausesSummary, href: iso27001Href({ section: "clauses" }) },
    { key: "annex", name: t("annexA"), summary: activeReadiness.annexASummary, href: packHref(ISO27001_PACK_KEY, "A") },
  ].map(({ key, name, summary, href }) => {
    const applicable = summary.total - summary.notApplicable;
    const standing = `${name}: ${t("ofMet", { met: formatCount(summary.met), applicable: formatCount(applicable) })}`;
    return (
      <StatTile
        key={key}
        href={href}
        linkLabel={standing}
        label={<TileLabel>{name}</TileLabel>}
        value={<Text hasTabularNumbers>{formatCount(summary.met)}</Text>}
        unit={t("ofMetUnit", { applicable: formatCount(applicable) })}
        progress={{ label: name, value: summary.met, max: Math.max(applicable, 1) }}
      />
    );
  }) : [];

  const countTiles = [
    { label: t("evidenceNotDefined"), count: activeReadiness?.evidenceNotDefinedCount ?? 0 },
  ].filter(({ count }) => count > 0);
  // One count would sit alone beside empty cells, so it takes the whole row.
  const countsLoneTile = countTiles.length === 1;

  const approvedSoa = soaSummary.latestApproved;
  const soaTile = approvedSoa ? (
    <StatTile
      label={<TileLabel>{t("statementOfApplicability")}</TileLabel>}
      href={iso27001Href({ section: "soa" })}
      linkLabel={t("statementOfApplicability")}
      value={<Text hasTabularNumbers>{t("approvedV", { versionNumber: formatCount(approvedSoa.versionNumber) })}</Text>}
      facts={approvedSoa.approvedAt
        ? [<Text key="approved" type="supporting" color="secondary"><DateText value={approvedSoa.approvedAt} /></Text>]
        : undefined}
    />
  ) : (
    <StatTile
      label={<TileLabel>{t("statementOfApplicability")}</TileLabel>}
      href={iso27001Href({ section: "soa" })}
      linkLabel={t("statementOfApplicability")}
      value={(
        <Text color="secondary">
          {soaSummary.activeDraft ? t("draftVInProgress", { versionNumber: formatCount(soaSummary.activeDraft.versionNumber) }) : t("notStarted")}
        </Text>
      )}
    />
  );

  const dispositionColumns: TableColumn<IsmsReviewerDisposition>[] = [
    {
      key: "target",
      header: t("reviewedRecord"),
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
      header: t("reviewerDisposition"),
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
      header: t("auditEngagement"),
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
      header: t("reviewedRecord"),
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
      <ContentStack>
        {readinessPanel}
        {subsetTiles.length > 0 && <TileGrid maxColumns={2} aria-label={t("readiness")}>{subsetTiles}</TileGrid>}
        <TileGrid maxColumns={3} aria-label={t("iso27001ISMSSummary")}>
          {soaTile}
          <StatTile
            label={<TileLabel>{t("riskSnapshots")}</TileLabel>}
            href={iso27001Href({ section: "risks" })}
            linkLabel={t("riskSnapshots")}
            value={<Text hasTabularNumbers>{formatCount(riskSummary.snapshotCount)}</Text>}
            facts={[(
              <Text key="risks" type="supporting" color="secondary" hasTabularNumbers>
                {t("liveRisk", { count: riskSummary.totalRisks, totalRisks: formatCount(riskSummary.totalRisks) })}
              </Text>
            )]}
          />
          {gapsNeedSoaSetup ? (
            <StatTile label={<TileLabel>{t("openISMSGaps")}</TileLabel>} value={<Text color="secondary">{t("setupNeeded")}</Text>} />
          ) : (
            <StatTile
              label={<TileLabel>{t("openISMSGaps")}</TileLabel>}
              href={iso27001Href({ section: "gaps" })}
              linkLabel={t("openISMSGaps")}
              value={<Text hasTabularNumbers>{formatCount(gaps.length)}</Text>}
              facts={[<Text key="kinds" type="supporting" color="secondary">{t("annexAPoliciesAndRisks")}</Text>]}
            />
          )}
          {countTiles.map(({ label, count }) => {
            const tile = { label: <TileLabel>{label}</TileLabel>, value: <Text hasTabularNumbers>{formatCount(count)}</Text> };
            return countsLoneTile ? <WideTile key={label} {...tile} /> : <StatTile key={label} {...tile} />;
          })}
        </TileGrid>
      </ContentStack>

      {!packActivated && (
        <Region title={t("activateISOIEC270012022FrameworkPack")}>
          <EmptyState
            variant="first-use"
            hint={t("openFrameworksToActivateISOIEC27001")}
            action={(
              <Actions>
                <Button label={t("openFrameworks")} variant="primary" href={workspaceHref("frameworks")} />
                <Button
                  label={t("openStatementOfApplicability")}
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
            {t("isoIEC270012022IsNotActive")}</EmptyState>
        </Region>
      )}

      {reviewerDispositions.length > 0 && (
        <Region title={t("externalReviewerDispositions")}>
          <RegisterTable<IsmsReviewerDisposition>
            kind="records"
            aria-label={t("externalReviewerDispositions")}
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
