import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import { ContentStack, Region, RegisterTable, RequirementCode, RowSummary } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { countText, familyLabels, SafeguardStatusText, safeguardName } from "./labels";
import { SAFEGUARD_FAMILIES, type Safeguard, type SafeguardAnswer } from "./transport";

type SafeguardRow = { safeguard: Safeguard; answer: SafeguardAnswer | undefined };

/** `Required` or `Addressable`: how the Security Rule treats an implementation specification. */
export function requirementText(safeguard: Safeguard): string {
  return safeguard.required ? "Required" : "Addressable";
}

/**
 * The Security Rule's safeguards under their section headings, one row each: the reference and name, whether the rule
 * requires it, and its answer. The summary, the note and who answered sit behind the row, in its drawer.
 */
export function SafeguardsTab({ safeguards, answers, openId, hrefFor, onOpen }: {
  safeguards: readonly Safeguard[];
  answers: readonly SafeguardAnswer[];
  openId: string | null;
  hrefFor: (id: string) => string;
  onOpen: (id: string) => void;
}) {
  const answerOf = new Map(answers.map((answer) => [answer.safeguardId, answer]));

  function title(safeguard: Safeguard) {
    return (
      <Link
        href={hrefFor(safeguard.id)}
        aria-current={openId === safeguard.id ? "true" : undefined}
        onClick={(event: MouseEvent) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onOpen(safeguard.id);
        }}
      >
        <RequirementCode>{safeguard.id}</RequirementCode> {safeguardName(safeguard)}
      </Link>
    );
  }

  const columns: TableColumn<SafeguardRow>[] = [
    {
      key: "safeguard",
      header: "Safeguard",
      width: proportional(3, { minWidth: 0 }),
      renderCell: ({ safeguard }) => title(safeguard),
    },
    {
      key: "requirement",
      header: "Requirement",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ safeguard }) => <Text color="secondary">{requirementText(safeguard)}</Text>,
    },
    {
      key: "status",
      header: "Answer",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: ({ answer }) => <SafeguardStatusText status={answer?.status ?? null} />,
    },
  ];

  const narrowColumns: TableColumn<SafeguardRow>[] = [{
    key: "safeguard",
    header: "Safeguard",
    renderCell: ({ safeguard, answer }) => (
      <RowSummary
        title={title(safeguard)}
        status={<SafeguardStatusText status={answer?.status ?? null} />}
        meta={requirementText(safeguard)}
      />
    ),
  }];

  return (
    <ContentStack>
      {SAFEGUARD_FAMILIES.map((family) => {
        const rows = safeguards
          .filter((safeguard) => safeguard.family === family)
          .map((safeguard) => ({ safeguard, answer: answerOf.get(safeguard.id) }));
        if (rows.length === 0) return null;
        const answered = rows.filter(({ answer }) => answer !== undefined).length;
        return (
          <Region key={family} title={familyLabels[family]} meta={`${countText(answered, rows.length)} answered`}>
            <RegisterTable
              kind="records"
              aria-label={familyLabels[family]}
              data={rows}
              idKey={({ safeguard }) => safeguard.id}
              columns={columns}
              narrowColumns={narrowColumns}
            />
          </Region>
        );
      })}
    </ContentStack>
  );
}
