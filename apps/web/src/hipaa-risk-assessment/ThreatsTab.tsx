import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { riskRecordHref } from "../risk-register/route";
import { ContentStack, InlineFacts, Region, RegisterTable, RowSummary } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { countText, scoreText, sourceLabels } from "./labels";
import { THREAT_SOURCES, type Threat, type ThreatRating } from "./transport";

type ThreatRow = { threat: Threat; rating: ThreatRating | undefined };

export function applicabilityText(rating: ThreatRating | undefined): string {
  return rating === undefined ? "Not rated" : rating.applicable ? "Applies" : "Does not apply";
}

function Applicability({ rating }: { rating: ThreatRating | undefined }) {
  return <Text color={rating?.applicable ? undefined : "secondary"}>{applicabilityText(rating)}</Text>;
}

function Score({ rating }: { rating: ThreatRating | undefined }) {
  return rating?.applicable
    ? <Text hasTabularNumbers>{scoreText(rating)}</Text>
    : <Text color="secondary">—</Text>;
}

/** The risk register record a rated threat was added to, or where one is still missing. */
export function LinkedRisk({ threat, rating }: { threat: Threat; rating: ThreatRating | undefined }) {
  if (rating?.riskId) {
    return <Link href={riskRecordHref(rating.riskId)} label={`Linked risk for ${threat.title}`}>Linked</Link>;
  }
  return <Text color="secondary">{rating?.applicable ? "Not linked" : "—"}</Text>;
}

/**
 * The threats to electronic protected health information by where they come from, one row each: whether it applies,
 * its likelihood times impact, and the risk register record it became. The description and the note sit in its drawer.
 */
export function ThreatsTab({ threats, ratings, openKey, hrefFor, onOpen }: {
  threats: readonly Threat[];
  ratings: readonly ThreatRating[];
  openKey: string | null;
  hrefFor: (key: string) => string;
  onOpen: (key: string) => void;
}) {
  const ratingOf = new Map(ratings.map((rating) => [rating.threatKey, rating]));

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
        {threat.title}
      </Link>
    );
  }

  const columns: TableColumn<ThreatRow>[] = [
    {
      key: "threat",
      header: "Threat",
      width: proportional(2.6, { minWidth: 0 }),
      renderCell: ({ threat }) => title(threat),
    },
    {
      key: "applies",
      header: "Applies",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ rating }) => <Applicability rating={rating} />,
    },
    {
      key: "score",
      header: "Likelihood × impact",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: ({ rating }) => <Score rating={rating} />,
    },
    {
      key: "risk",
      header: "Risk register",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ threat, rating }) => <LinkedRisk threat={threat} rating={rating} />,
    },
  ];

  const narrowColumns: TableColumn<ThreatRow>[] = [{
    key: "threat",
    header: "Threat",
    renderCell: ({ threat, rating }) => (
      <RowSummary
        title={title(threat)}
        meta={<InlineFacts items={[
          applicabilityText(rating),
          rating?.applicable && scoreText(rating),
          rating?.riskId && "Linked to a risk",
        ]} />}
      />
    ),
  }];

  return (
    <ContentStack>
      {THREAT_SOURCES.map((source) => {
        const rows = threats
          .filter((threat) => threat.source === source)
          .map((threat) => ({ threat, rating: ratingOf.get(threat.key) }));
        if (rows.length === 0) return null;
        const rated = rows.filter(({ rating }) => rating !== undefined).length;
        return (
          <Region key={source} title={sourceLabels[source]} meta={`${countText(rated, rows.length)} rated`}>
            <RegisterTable
              kind="records"
              aria-label={`${sourceLabels[source]} threats`}
              data={rows}
              idKey={({ threat }) => threat.key}
              columns={columns}
              narrowColumns={narrowColumns}
            />
          </Region>
        );
      })}
    </ContentStack>
  );
}
