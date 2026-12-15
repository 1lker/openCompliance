import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { InlineRow, TightStack } from "../ui/layout";
import { riskLevels, type Risk, type RiskLevel } from "./transport";

const levels: RiskLevel[] = ["low", "medium", "high"];
const rows = [...levels].reverse().map((likelihood) => ({ likelihood }));
type MatrixRow = { likelihood: RiskLevel };
export type MatrixCell = `${RiskLevel}-${RiskLevel}` | "unassessed";

export function riskCell({ likelihood, impact }: Risk): MatrixCell {
  return likelihood && impact ? `${likelihood}-${impact}` : "unassessed";
}

export function readMatrixCell(search: string): MatrixCell | null {
  const value = new URLSearchParams(search).get("matrix");
  if (value === "unassessed") return value;
  for (const likelihood of levels) {
    for (const impact of levels) {
      const cell = `${likelihood}-${impact}` as const;
      if (value === cell) return cell;
    }
  }
  return null;
}

export function withMatrix(href: string, cell: MatrixCell | null) {
  return cell ? `${href}${href.includes("?") ? "&" : "?"}matrix=${cell}` : href;
}

// Only a complete assessment belongs to a rated matrix cell.
export function riskRatingLabel({ likelihood, impact }: Risk) {
  if (!likelihood || !impact) return null;
  return riskLevels[levels.indexOf(likelihood) > levels.indexOf(impact) ? likelihood : impact];
}

export default function RiskMatrix({ risks, selected, onChange }: {
  risks: Risk[];
  selected: MatrixCell | null;
  onChange: (cell: MatrixCell | null) => void;
}) {
  const counts = new Map<MatrixCell, number>();
  for (const risk of risks) {
    const cell = riskCell(risk);
    counts.set(cell, (counts.get(cell) ?? 0) + 1);
  }
  const columns: TableColumn<MatrixRow>[] = [
    {
      key: "likelihood",
      header: "Likelihood",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: ({ likelihood }) => <Text>{riskLevels[likelihood]}</Text>,
    },
    ...levels.map((impact): TableColumn<MatrixRow> => ({
      key: impact,
      header: riskLevels[impact],
      align: "center",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ likelihood }) => {
        const cell = `${likelihood}-${impact}` as const;
        const count = counts.get(cell) ?? 0;
        return (
          <ToggleButton
            label={`${riskLevels[likelihood]} likelihood, ${riskLevels[impact]} impact, ${count} ${count === 1 ? "risk" : "risks"}`}
            isPressed={selected === cell}
            onPressedChange={(pressed) => onChange(pressed ? cell : null)}
          >
            <Text as="span" hasTabularNumbers color={count ? "primary" : "secondary"} weight={count ? "medium" : undefined}>{count}</Text>
          </ToggleButton>
        );
      },
    })),
  ];

  return (
    <TightStack>
      <InlineRow justify="between">
        <Text weight="medium">Likelihood × Impact</Text>
        <ToggleButton label={`Unassessed ${counts.get("unassessed") ?? 0}`}
          isPressed={selected === "unassessed"}
          onPressedChange={(pressed) => onChange(pressed ? "unassessed" : null)} />
      </InlineRow>
      <Table aria-label="Risk matrix" data={rows} idKey="likelihood" columns={columns} dividers="none" />
    </TightStack>
  );
}
