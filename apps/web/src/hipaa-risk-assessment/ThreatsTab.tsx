import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { ContentStack, InlineFacts, Region, RegisterTable, RowSummary } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { countText, scoreText, sourceLabels } from "./labels";
import { THREAT_SOURCES, type Threat, type ThreatRating } from "./transport";

type ThreatRow = { threat: Threat; rating: ThreatRating | undefined };

export function applicabilityText(rating: ThreatRating | undefined): string {
  return rating === undefined ? "Not rated" : rating.applicable ? "Applies" : "Does not apply";
}

/** `4 × 4 = 16` for a threat that applies, else whether it was rated at all. */
export function ratingSummary(rating: ThreatRating | undefined): string {
  return rating?.applicable ? scoreText(rating) : applicabilityText(rating);
}

function Rating({ rating }: { rating: ThreatRating | undefined }) {
  return (
    <Text hasTabularNumbers color={rating?.applicable ? undefined : "secondary"}>
      {ratingSummary(rating)}
    </Text>
  );
}

/** Whether a threat that applies has its risk in the register; the link to the risk is in the threat's drawer. */
function riskText(rating: ThreatRating | undefined): string {
  return rating?.riskId ? "Linked" : rating?.applicable ? "Not linked" : "—";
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
      key: "rating",
      header: "Rating",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: ({ rating }) => <Rating rating={rating} />,
    },
    {
      key: "risk",
      header: "Risk register",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ rating }) => <Text color={rating?.riskId ? undefined : "secondary"}>{riskText(rating)}</Text>,
    },
  ];

  const narrowColumns: TableColumn<ThreatRow>[] = [{
    key: "threat",
    header: "Threat",
    renderCell: ({ threat, rating }) => (
      <RowSummary
        title={title(threat)}
        meta={<InlineFacts items={[ratingSummary(rating), rating?.riskId && "Linked to a risk"]} />}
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
