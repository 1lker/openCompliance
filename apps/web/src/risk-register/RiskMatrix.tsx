import { Collapsible } from "@astryxdesign/core/Collapsible";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { ContentStack, InlineRow } from "../ui/layout";
import { useState } from "react";
import {
  impactScores, likelihoodScores, riskLevels, riskScoresOf, RISK_SCORES, type Risk, type RiskLevel, type RiskScore,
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

function Matrix({ assessment, counts, selected, onChange }: {
  assessment: Assessment;
  counts: Map<MatrixCell, number>;
  selected: MatrixCell | null;
  onChange: (cell: MatrixCell | null) => void;
}) {
  const name = assessment === "inherent" ? "Inherent" : "Residual";
  const columns: TableColumn<MatrixRow>[] = [
    {
      key: "likelihood",
      header: "Likelihood / Impact",
      width: proportional(2.5, { minWidth: 0 }),
      renderCell: ({ likelihood }) => <Text color="secondary">{likelihoodScores[likelihood]}</Text>,
    },
    ...RISK_SCORES.map((impact): TableColumn<MatrixRow> => ({
      key: String(impact),
      header: <Text as="span" hasTabularNumbers>{impact}</Text>,
      align: "center",
      width: proportional(1, { minWidth: 0 }),
      // An empty cell has nothing to filter by: it stays in the grid, muted and out of the tab order.
      renderCell: ({ likelihood }) => {
        const cell = `${assessment}-${likelihood}-${impact}` as const;
        const count = counts.get(cell) ?? 0;
        return (
          <ToggleButton
            label={`${name}: ${likelihoodScores[likelihood]} likelihood, ${impactScores[impact]} impact, ${count} ${count === 1 ? "risk" : "risks"}`}
            isPressed={selected === cell}
            isDisabled={!count && selected !== cell}
            onPressedChange={(pressed) => onChange(pressed ? cell : null)}
          >
            <Text as="span" hasTabularNumbers color={count ? "primary" : "secondary"} weight={count ? "medium" : undefined}>{count}</Text>
          </ToggleButton>
        );
      },
    })),
  ];
  return (
    <Table aria-label={`${name} risk matrix, likelihood by impact`} data={rows} idKey="likelihood" columns={columns} dividers="none" />
  );
}

export default function RiskMatrix({ risks, selected, onChange }: {
  risks: Risk[];
  selected: MatrixCell | null;
  onChange: (cell: MatrixCell | null) => void;
}) {
  const counts = new Map<MatrixCell, number>();
  for (const risk of risks) {
    for (const cell of riskCells(risk)) counts.set(cell, (counts.get(cell) ?? 0) + 1);
  }
  // Closed until asked for, or while a cell filters the list; one assessment at a time.
  const [isOpen, setIsOpen] = useState(selected !== null);
  const [shown, setShown] = useState<Assessment>(selected?.startsWith("residual") ? "residual" : "inherent");
  const unassessed = counts.get("unassessed") ?? 0;
  return (
    <Collapsible trigger={<Text weight="medium">Risk matrix</Text>} isOpen={isOpen || selected !== null}
      onOpenChange={(open) => { setIsOpen(open); if (!open && selected) onChange(null); }}>
      <ContentStack>
        <InlineRow justify="between">
          <SegmentedControl label="Assessment shown in the risk matrix" size="sm" value={shown}
            onChange={(value) => setShown(value as Assessment)}>
            <SegmentedControlItem value="inherent" label="Inherent" />
            <SegmentedControlItem value="residual" label="Residual" />
          </SegmentedControl>
          {(unassessed > 0 || selected === "unassessed") && (
            <ToggleButton label={`Unassessed ${unassessed}`}
              isPressed={selected === "unassessed"}
              onPressedChange={(pressed) => onChange(pressed ? "unassessed" : null)} />
          )}
        </InlineRow>
        <Matrix assessment={shown} counts={counts} selected={selected} onChange={onChange} />
      </ContentStack>
    </Collapsible>
  );
}
