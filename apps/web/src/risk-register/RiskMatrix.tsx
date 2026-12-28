import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Text } from "@astryxdesign/core/Text";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { ContentStack, InlineRow, TightStack } from "../ui/layout";
import { TileGrid } from "../ui/layout/Grids";
import { SeverityGrid, SeverityLegend, type SeverityGridRow } from "../ui/layout/SeverityGrid";
import { RegisterOverview, type OverviewFigure } from "../ui/layout/RegisterOverview";
import { useIsNarrow } from "../ui/breakpoints";
import { useState } from "react";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import {
  impactScores, likelihoodScores, riskLevels, riskScoresOf, RISK_SCORES, scoreLevel, type Risk, type RiskLevel, type RiskScore,
} from "./transport";

type Assessment = "inherent" | "residual";
export type MatrixCell = `${Assessment}-${RiskScore}-${RiskScore}` | "unassessed";

function cellOf(assessment: Assessment, likelihood: RiskScore | null, impact: RiskScore | null): MatrixCell | null {
  return likelihood && impact ? `${assessment}-${likelihood}-${impact}` : null;
}

/** The cells a risk sits in: its inherent cell, or "unassessed", and its residual cell when rated. Suggested scores count as unassessed. */
export function riskCells(risk: Risk): MatrixCell[] {
  if (risk.suggested) return ["unassessed"];
  const scores = riskScoresOf(risk);
  const inherent = cellOf("inherent", scores.likelihood, scores.impact) ?? "unassessed";
  const residual = cellOf("residual", scores.residualLikelihood, scores.residualImpact);
  return residual ? [inherent, residual] : [inherent];
}

export function readMatrixCell(search: string): MatrixCell | null {
  const value = new URLSearchParams(search).get("matrix");
  if (value === "unassessed") return value;
  const match = /^(inherent|residual)-([1-5])-([1-5])$/.exec(value ?? "");
  return match ? value as MatrixCell : null;
}

export function withMatrix(href: string, cell: MatrixCell | null) {
  return cell ? `${href}${href.includes("?") ? "&" : "?"}matrix=${cell}` : href;
}

// Only a complete assessment has a rating: the higher of its likelihood and impact bands. A suggested one is none.
export function riskRating({ likelihood, impact, suggested }: Risk) {
  if (suggested || !likelihood || !impact) return null;
  const levels: RiskLevel[] = ["low", "medium", "high"];
  return levels.indexOf(likelihood) > levels.indexOf(impact) ? likelihood : impact;
}

export function riskRatingLabel(risk: Risk) {
  const level = riskRating(risk);
  return level ? riskLevels[level] : null;
}

/** A cell's band, as a risk's rating reads: the higher of its likelihood and impact bands. */
export function cellLevel(likelihood: RiskScore, impact: RiskScore): RiskLevel {
  const order: RiskLevel[] = ["low", "medium", "high"];
  const [a, b] = [scoreLevel(likelihood), scoreLevel(impact)];
  return order.indexOf(a) > order.indexOf(b) ? a : b;
}

function Matrix({ assessment, counts, selected, onChange, isNarrow }: {
  assessment: Assessment;
  counts: Map<MatrixCell, number>;
  selected: MatrixCell | null;
  onChange: (cell: MatrixCell | null) => void;
  isNarrow: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const name = assessment === "inherent" ? t("risks.inherent") : t("risks.residual");
  const rows: SeverityGridRow[] = [...RISK_SCORES].reverse().map((likelihood) => ({
    key: String(likelihood),
    // A phone keeps the five cells wide enough to press: its rows say their score, and each cell's name the words.
    header: isNarrow ? <Text hasTabularNumbers>{formatInlineCount(likelihood)}</Text> : (
      <InlineRow><Text hasTabularNumbers>{formatInlineCount(likelihood)}</Text><Text color="secondary">{likelihoodScores[likelihood]}</Text></InlineRow>
    ),
    // Only a cell that holds risks takes its band's colour and is a button that filters the list.
    cells: RISK_SCORES.map((impact) => {
      const cell = `${assessment}-${likelihood}-${impact}` as const;
      const count = counts.get(cell) ?? 0;
      const band = cellLevel(likelihood, impact);
      return {
        key: String(impact),
        severity: count > 0 ? band : undefined,
        content: (count > 0 || selected === cell) && (
          <ToggleButton
            label={t("risks.matrixCell", {
              name, likelihood: likelihoodScores[likelihood], impact: impactScores[impact],
              band: riskLevels[band], count, value: formatInlineCount(count),
            })}
            isPressed={selected === cell}
            onPressedChange={(pressed) => onChange(pressed ? cell : null)}
          >
            <Text as="span" hasTabularNumbers weight="medium">{formatInlineCount(count)}</Text>
          </ToggleButton>
        ),
      };
    }),
  }));
  return (
    <TightStack>
      {!isNarrow && <Text weight="medium">{name}</Text>}
      {/* The rows' axis names itself in the corner and the columns' in a header over them; the words of each score are
          in each cell's name. */}
      <SeverityGrid label={t("risks.matrixLabel", { name })} isCompact={isNarrow} rows={rows}
        corner={isNarrow ? <VisuallyHidden>{t("risks.likelihood")}</VisuallyHidden> : t("risks.likelihood")}
        columnAxis={t("risks.impact")}
        columns={RISK_SCORES.map((impact) => ({ key: String(impact), header: <Text hasTabularNumbers>{formatInlineCount(impact)}</Text> }))} />
      {isNarrow && <Text type="supporting" color="secondary">{t("risks.matrixHint")}</Text>}
    </TightStack>
  );
}

export default function RiskMatrix({ risks, selected, onChange, isOpen, onOpenChange }: {
  risks: Risk[];
  selected: MatrixCell | null;
  onChange: (cell: MatrixCell | null) => void;
  /** Kept by the register, which stays mounted while a search, tab or sort change withdraws the matrix. */
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const counts = new Map<MatrixCell, number>();
  const levels: Record<Assessment, Record<RiskLevel, number>> = {
    inherent: { low: 0, medium: 0, high: 0 },
    residual: { low: 0, medium: 0, high: 0 },
  };
  let withoutResidual = 0;
  for (const risk of risks) {
    for (const cell of riskCells(risk)) counts.set(cell, (counts.get(cell) ?? 0) + 1);
    if (risk.suggested) continue;
    const scores = riskScoresOf(risk);
    if (scores.likelihood && scores.impact) levels.inherent[cellLevel(scores.likelihood, scores.impact)] += 1;
    if (scores.residualLikelihood && scores.residualImpact) {
      levels.residual[cellLevel(scores.residualLikelihood, scores.residualImpact)] += 1;
    } else if (scores.likelihood && scores.impact) withoutResidual += 1;
  }
  const hasResidual = Object.values(levels.residual).some((count) => count > 0);
  const isNarrow = useIsNarrow();
  const [shown, setShown] = useState<Assessment>(selected?.startsWith("residual") ? "residual" : "inherent");
  const unassessed = counts.get("unassessed") ?? 0;
  const unassessedToggle = unassessed > 0 && (
    <ToggleButton label={t("risks.unassessedButton", { value: formatInlineCount(unassessed) })}
      isPressed={selected === "unassessed"}
      onPressedChange={(pressed) => onChange(pressed ? "unassessed" : null)} />
  );
  const figure = (assessment: Assessment, total: number, note: string | undefined): OverviewFigure => ({
    key: assessment,
    label: assessment === "inherent" ? t("risks.inherentRating") : t("risks.residualRating"),
    note,
    total,
    segments: ([["high", "error"], ["medium", "warning"], ["low", "neutral"]] as const).map(([level, variant]) => ({
      label: riskLevels[level], count: levels[assessment][level], variant,
    })),
  });
  return (
    <RegisterOverview
      label={t("risks.assessment")}
      figures={[
        figure("inherent", risks.length, unassessed ? t("risks.unassessedCount", { value: formatInlineCount(unassessed) }) : undefined),
        ...(hasResidual ? [figure("residual", risks.length,
          withoutResidual ? t("risks.withoutResidualCount", { value: formatInlineCount(withoutResidual) }) : undefined)] : []),
      ]}
      detailLabel={t("risks.matrix")}
      isOpen={isOpen || selected !== null}
      onOpenChange={(open) => { onOpenChange(open); if (!open && selected) onChange(null); }}
    >
      <ContentStack>
        {isNarrow && hasResidual && (
          <InlineRow justify="between">
            <SegmentedControl label={t("risks.matrixAssessment")} value={shown}
              onChange={(value) => setShown(value as Assessment)}>
              <SegmentedControlItem value="inherent" label={t("risks.inherent")} />
              <SegmentedControlItem value="residual" label={t("risks.residual")} />
            </SegmentedControl>
            {unassessedToggle}
          </InlineRow>
        )}
        {isNarrow
          ? <Matrix assessment={hasResidual ? shown : "inherent"} counts={counts} selected={selected} onChange={onChange} isNarrow />
          : (
            <TileGrid maxColumns={2} aria-label={t("risks.matrices")}>
              <Matrix assessment="inherent" counts={counts} selected={selected} onChange={onChange} isNarrow={false} />
              {hasResidual && (
                <Matrix assessment="residual" counts={counts} selected={selected} onChange={onChange} isNarrow={false} />
              )}
            </TileGrid>
          )}
        {/* The key to the colours; a risk without an inherent assessment is in neither grid, so its count follows them. */}
        <InlineRow justify="between">
          <SeverityLegend label={t("risks.matrixColours")}
            steps={(["low", "medium", "high"] as const).map((level) => ({ severity: level, label: t("risks.levelRisk", { level: riskLevels[level] }) }))} />
          {(!isNarrow || !hasResidual) && unassessedToggle}
        </InlineRow>
      </ContentStack>
    </RegisterOverview>
  );
}
