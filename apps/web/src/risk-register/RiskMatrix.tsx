import { Collapsible } from "@astryxdesign/core/Collapsible";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { ContentStack, InlineFacts, InlineRow, TightStack } from "../ui/layout";
import { TileGrid } from "../ui/layout/Grids";
import { SeverityCell } from "../ui/layout/SeverityCell";
import { useIsNarrow } from "../ui/breakpoints";
import { useState } from "react";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import {
  impactScores, likelihoodScores, riskLevels, riskScoresOf, RISK_SCORES, scoreLevel, type Risk, type RiskLevel, type RiskScore,
} from "./transport";

type Assessment = "inherent" | "residual";
type MatrixRow = { likelihood: RiskScore };
const rows: MatrixRow[] = [...RISK_SCORES].reverse().map((likelihood) => ({ likelihood }));
export type MatrixCell = `${Assessment}-${RiskScore}-${RiskScore}` | "unassessed";

function cellOf(assessment: Assessment, likelihood: RiskScore | null, impact: RiskScore | null): MatrixCell | null {
  return likelihood && impact ? `${assessment}-${likelihood}-${impact}` : null;
}

/** The cells a risk sits in: its inherent cell, or "unassessed", and its residual cell when rated. */
export function riskCells(risk: Risk): MatrixCell[] {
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

// Only a complete assessment has a rating: the higher of its likelihood and impact bands.
export function riskRatingLabel({ likelihood, impact }: Risk) {
  if (!likelihood || !impact) return null;
  const levels: RiskLevel[] = ["low", "medium", "high"];
  return riskLevels[levels.indexOf(likelihood) > levels.indexOf(impact) ? likelihood : impact];
}

/** A cell's band, as a risk's rating reads: the higher of its likelihood and impact bands. */
function cellLevel(likelihood: RiskScore, impact: RiskScore): RiskLevel {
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
  const name = assessment === "inherent" ? "Inherent" : "Residual";
  const columns: TableColumn<MatrixRow>[] = [
    {
      key: "likelihood",
      header: isNarrow ? <VisuallyHidden>Likelihood / Impact</VisuallyHidden> : "Likelihood / Impact",
      // A phone keeps the five cells wide enough to press: its rows say their score, and each cell's name the words.
      width: proportional(isNarrow ? 1 : 2.5, { minWidth: 0 }),
      renderCell: ({ likelihood }) => isNarrow ? <Text hasTabularNumbers>{likelihood}</Text> : (
        <InlineRow><Text hasTabularNumbers>{likelihood}</Text><Text color="secondary">{likelihoodScores[likelihood]}</Text></InlineRow>
      ),
    },
    ...RISK_SCORES.map((impact): TableColumn<MatrixRow> => ({
      key: String(impact),
      // The column says its impact score; the words are in each cell's name, as a narrow column cannot hold them.
      header: <Text as="span" hasTabularNumbers>{impact}</Text>,
      align: "center",
      width: proportional(1, { minWidth: 0 }),
      // Only a cell that holds risks takes its band's colour and is a button that filters the list.
      renderCell: ({ likelihood }) => {
        const cell = `${assessment}-${likelihood}-${impact}` as const;
        const count = counts.get(cell) ?? 0;
        return (
          <SeverityCell severity={count > 0 ? cellLevel(likelihood, impact) : undefined}>
            {(count > 0 || selected === cell) && (
              <ToggleButton
                label={`${name}: ${likelihoodScores[likelihood]} likelihood, ${impactScores[impact]} impact, ${count} ${count === 1 ? "risk" : "risks"}`}
                isPressed={selected === cell}
                onPressedChange={(pressed) => onChange(pressed ? cell : null)}
              >
                <Text as="span" hasTabularNumbers weight="medium">{count}</Text>
              </ToggleButton>
            )}
          </SeverityCell>
        );
      },
    })),
  ];
  return (
    <TightStack>
      {!isNarrow && <Text weight="medium">{name}</Text>}
      <Table aria-label={`${name} risk matrix, likelihood by impact`} data={rows} idKey="likelihood" columns={columns} dividers="none" />
      {isNarrow && <Text type="supporting" color="secondary">Rows are likelihood, columns impact, from 1 to 5.</Text>}
    </TightStack>
  );
}

export default function RiskMatrix({ risks, selected, onChange }: {
  risks: Risk[];
  selected: MatrixCell | null;
  onChange: (cell: MatrixCell | null) => void;
}) {
  const counts = new Map<MatrixCell, number>();
  let high = 0;
  let withoutResidual = 0;
  for (const risk of risks) {
    for (const cell of riskCells(risk)) counts.set(cell, (counts.get(cell) ?? 0) + 1);
    if (riskRatingLabel(risk) === riskLevels.high) high += 1;
    const scores = riskScoresOf(risk);
    if (scores.likelihood && scores.impact && !(scores.residualLikelihood && scores.residualImpact)) withoutResidual += 1;
  }
  const isNarrow = useIsNarrow();
  // Closed until asked for, or while a cell filters the list; its heading says what matters without a click.
  const [isOpen, setIsOpen] = useState(selected !== null);
  const [shown, setShown] = useState<Assessment>(selected?.startsWith("residual") ? "residual" : "inherent");
  const unassessed = counts.get("unassessed") ?? 0;
  const unassessedToggle = (
    <ToggleButton label={`Unassessed ${unassessed}`}
      isPressed={selected === "unassessed"}
      onPressedChange={(pressed) => onChange(pressed ? "unassessed" : null)} />
  );
  const trigger = (
    <InlineRow>
      <Text weight="medium">Risk matrix</Text>
      <InlineFacts items={[
        `${high} high`,
        withoutResidual ? `${withoutResidual} without residual` : null,
        unassessed ? `${unassessed} unassessed` : null,
      ]} />
    </InlineRow>
  );
  return (
    <Collapsible trigger={trigger} isOpen={isOpen || selected !== null}
      onOpenChange={(open) => { setIsOpen(open); if (!open && selected) onChange(null); }}>
      <ContentStack>
        {isNarrow && (
          <InlineRow justify="between">
            <SegmentedControl label="Assessment shown in the risk matrix" size="sm" value={shown}
              onChange={(value) => setShown(value as Assessment)}>
              <SegmentedControlItem value="inherent" label="Inherent" />
              <SegmentedControlItem value="residual" label="Residual" />
            </SegmentedControl>
            {unassessedToggle}
          </InlineRow>
        )}
        {isNarrow
          ? <Matrix assessment={shown} counts={counts} selected={selected} onChange={onChange} isNarrow />
          : (
            <TileGrid maxColumns={2} aria-label="Risk matrices">
              <Matrix assessment="inherent" counts={counts} selected={selected} onChange={onChange} isNarrow={false} />
              <Matrix assessment="residual" counts={counts} selected={selected} onChange={onChange} isNarrow={false} />
            </TileGrid>
          )}
        {/* A risk without an inherent assessment is in neither grid: its count follows them. */}
        {!isNarrow && <InlineRow justify="end">{unassessedToggle}</InlineRow>}
      </ContentStack>
    </Collapsible>
  );
}
