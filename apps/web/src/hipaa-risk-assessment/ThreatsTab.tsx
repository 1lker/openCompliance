import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { ContentStack, FoldedRows, InlineFacts, Region, RegisterTable, RowSummary } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import {
  HighRiskText,
  isHighRisk,
  matchCountText,
  matchesRating,
  threatFacts,
  threatText,
} from "./labels";
import type { RatingFilter } from "./route";
import { THREAT_SOURCES, type Threat, type ThreatRating } from "./transport";

type ThreatRow = { threat: Threat; rating: ThreatRating | undefined };

/**
 * The threats to electronic protected health information by where they come from, each source with how many are rated
 * (under a filter, how many of its threats the filter keeps), one two-line row each: the threat and, when its rating
 * falls in the risk register's high band, that mark; under it its likelihood and impact, any other band, and whether
 * its risk is in the register, or that it is not rated or does not apply. The description and the note sit in its
 * drawer. Under a filter a source with no match is left out; with no filter a source whose threats were all rated when
 * the tab opened folds its rows away (one the reader finishes meanwhile stays open under their hand).
 */
export function ThreatsTab({ threats, ratings, filter, openKey, hrefFor, onOpen, empty }: {
  threats: readonly Threat[];
  ratings: readonly ThreatRating[];
  filter: RatingFilter;
  openKey: string | null;
  hrefFor: (key: string) => string;
  onOpen: (key: string) => void;
  /** Shown in place of the sources when the filter matches no threat. */
  empty: ReactNode;
}) {
  const { t } = useTranslation("privacy");
  const ratingOf = new Map(ratings.map((rating) => [rating.threatKey, rating]));
  const [foldable] = useState(() => new Set(THREAT_SOURCES.filter((source) => {
    const rows = threats.filter((threat) => threat.source === source);
    return rows.length > 0 && rows.every(({ key }) => ratingOf.has(key));
  })));

  function title(threat: Threat) {
    return (
      <Link
        href={hrefFor(threat.key)}
        aria-current={openKey === threat.key ? "true" : undefined}
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onOpen(threat.key);
        }}
      >
        {threatText(threat, "title")}
      </Link>
    );
  }

  const columns: TableColumn<ThreatRow>[] = [{
    key: "threat",
    header: t("hipaa.threat"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: ({ threat, rating }) => (
      <RowSummary
        title={title(threat)}
        status={isHighRisk(rating) ? <HighRiskText /> : undefined}
        meta={<InlineFacts items={threatFacts(rating)} />}
        columns={[
          { key: "facts", size: "time", content: <InlineFacts items={threatFacts(rating)} /> },
        ]}
      />
    ),
  }];

  const sections = THREAT_SOURCES.map((source) => {
    const rows = threats
      .filter((threat) => threat.source === source)
      .map((threat) => ({ threat, rating: ratingOf.get(threat.key) }));
    const matches = rows.filter(({ rating }) => matchesRating(rating, filter));
    const rated = rows.filter(({ rating }) => rating !== undefined).length;
    return { source, rows, matches, rated };
  }).filter(({ matches }) => matches.length > 0);

  if (sections.length === 0) return <>{empty}</>;

  return (
    <ContentStack>
      {sections.map(({ source, rows, matches, rated }) => {
        const table = (
          <RegisterTable
            kind="records"
            aria-label={t("hipaa.sourceThreats", { source: t(`hipaa.source.${source}`) })}
            data={matches}
            idKey={({ threat }) => threat.key}
            columns={columns}
            isOneColumnList
          />
        );
        const isFolded = filter === "all" && foldable.has(source) && rated === rows.length;
        return (
          <Region
            key={source}
            title={t(`hipaa.source.${source}`)}
            meta={filter === "all"
              ? t("hipaa.ratedProgress", { done: formatInlineCount(rated), total: formatInlineCount(rows.length) })
              : matchCountText(matches.length, rows.length, true, "threat")}
          >
            {isFolded ? (
              <FoldedRows
                label={t("hipaa.threats", { count: rows.length, total: formatInlineCount(rows.length) })}
                defaultIsOpen={rows.some(({ threat }) => threat.key === openKey)}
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
