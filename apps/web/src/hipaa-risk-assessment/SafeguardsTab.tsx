import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { ContentStack, FoldedRows, InlineFacts, Region, RegisterTable, RequirementCode, RowSummary } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import {
  matchCountText,
  matchesAnswer,
  requirementText,
  SafeguardStatusText,
  safeguardText,
} from "./labels";
import type { AnswerFilter } from "./route";
import { SAFEGUARD_FAMILIES, type Safeguard, type SafeguardAnswer } from "./transport";

type SafeguardRow = { safeguard: Safeguard; answer: SafeguardAnswer | undefined };

/**
 * The Security Rule's safeguards under their section headings, each section with how many are answered (under a filter,
 * how many of its safeguards the filter keeps, as the toolbar counts the whole list), one two-line row per safeguard:
 * its name and answer over whether the rule requires it and its reference. The summary, the note and who answered sit
 * behind the row, in its drawer. Under a filter a section with no match is left out; with no filter a section that was
 * fully answered when the tab opened folds its rows away, so the unfinished ones lead (one the reader finishes meanwhile
 * stays open under their hand).
 */
export function SafeguardsTab({ safeguards, answers, filter, openId, hrefFor, onOpen, empty }: {
  safeguards: readonly Safeguard[];
  answers: readonly SafeguardAnswer[];
  filter: AnswerFilter;
  openId: string | null;
  hrefFor: (id: string) => string;
  onOpen: (id: string) => void;
  /** Shown in place of the sections when the filter matches no safeguard. */
  empty: ReactNode;
}) {
  const { t } = useTranslation("privacy");
  const answerOf = new Map(answers.map((answer) => [answer.safeguardId, answer]));
  const [foldable] = useState(() => new Set(SAFEGUARD_FAMILIES.filter((family) => {
    const rows = safeguards.filter((safeguard) => safeguard.family === family);
    return rows.length > 0 && rows.every(({ id }) => answerOf.has(id));
  })));

  function title(safeguard: Safeguard) {
    return (
      <Link
        href={hrefFor(safeguard.id)}
        aria-current={openId === safeguard.id ? "true" : undefined}
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onOpen(safeguard.id);
        }}
      >
        {safeguardText(safeguard, "name")}
      </Link>
    );
  }

  const columns: TableColumn<SafeguardRow>[] = [{
    key: "safeguard",
    header: t("hipaa.safeguard"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: ({ safeguard, answer }) => (
      <RowSummary
        title={title(safeguard)}
        status={<SafeguardStatusText status={answer?.status ?? null} />}
        meta={<InlineFacts items={[requirementText(safeguard), <RequirementCode>{safeguard.id}</RequirementCode>]} />}
        columns={[
          { key: "requirement", size: "text", content: requirementText(safeguard) },
          { key: "code", size: "reference", content: <RequirementCode>{safeguard.id}</RequirementCode> },
        ]}
      />
    ),
  }];

  const sections = SAFEGUARD_FAMILIES.map((family) => {
    const rows = safeguards
      .filter((safeguard) => safeguard.family === family)
      .map((safeguard) => ({ safeguard, answer: answerOf.get(safeguard.id) }));
    const matches = rows.filter(({ answer }) => matchesAnswer(answer, filter));
    const answered = rows.filter(({ answer }) => answer !== undefined).length;
    return { family, rows, matches, answered };
  }).filter(({ matches }) => matches.length > 0);

  if (sections.length === 0) return <>{empty}</>;

  return (
    <ContentStack>
      {sections.map(({ family, rows, matches, answered }) => {
        const table = (
          <RegisterTable
            kind="records"
            aria-label={t(`hipaa.family.${family}`)}
            data={matches}
            idKey={({ safeguard }) => safeguard.id}
            columns={columns}
            isOneColumnList
          />
        );
        const isFolded = filter === "all" && foldable.has(family) && answered === rows.length;
        return (
          <Region
            key={family}
            title={t(`hipaa.family.${family}`)}
            meta={filter === "all"
              ? t("hipaa.answeredProgress", { done: formatInlineCount(answered), total: formatInlineCount(rows.length) })
              : matchCountText(matches.length, rows.length, true, "safeguard")}
          >
            {isFolded ? (
              <FoldedRows
                label={t("hipaa.safeguards", { count: rows.length, total: formatInlineCount(rows.length) })}
                defaultIsOpen={rows.some(({ safeguard }) => safeguard.id === openId)}
              >
                {table}
              </FoldedRows>
            ) : table}
          </Region>
        );
      })}
    </ContentStack>
  );
}
