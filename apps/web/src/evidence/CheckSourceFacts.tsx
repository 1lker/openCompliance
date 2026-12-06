import { Code } from "@astryxdesign/core/Code";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check, CheckSource } from "../api";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";

const coverage: Record<CheckSource["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const reasons: Record<CheckSource["coverageReasons"][number], string> = {
  missing_permission: "missing permission",
  pagination_gap: "pagination gap",
  rate_limit: "rate limit",
  source_unavailable: "source unavailable",
  out_of_licence: "out of licence",
  unconfirmed_roster: "undecided roster difference",
};

const UNAVAILABLE = "Not available";

/** The noun a source is known by, and whether its name is a machine identifier users copy. */
function sourceNoun(source: CheckSource | null | undefined): { label: string; identifier: boolean } {
  if (source?.provider === "google_workspace") return { label: "Google Workspace tenant", identifier: false };
  if (source?.provider === "slack") return { label: "Slack workspace", identifier: false };
  if (source?.provider === "azure") return { label: "Azure subscription", identifier: false };
  if (source?.provider === "aws") return { label: "AWS account", identifier: false };
  if (source?.provider === "entra") return { label: "Microsoft Entra tenant", identifier: false };
  if (source?.provider === "okta") return { label: "Okta org", identifier: false };
  if (source?.provider === "rippling") return { label: "Rippling company", identifier: false };
  return { label: "Repository", identifier: true };
}

/**
 * A single-source check: the source by its own noun, the connector's health and
 * the coverage of that one source, without a count.
 */
export function CheckSourceFacts({ check }: { check: Check }) {
  const source = check.source;
  const noun = sourceNoun(source);
  const location = (
    <MetadataListItem label={noun.label}>
      {noun.identifier ? <Code>{check.repository}</Code> : <Text>{source?.targetName ?? check.repository}</Text>}
    </MetadataListItem>
  );
  if (!source) return location;
  const gaps = source.coverageReasons.map((reason) => reasons[reason]).join(", ");
  return (
    <>
      {location}
      <MetadataListItem label="Connection">
        {source.health ? <ConnectorHealthText state={source.health} /> : <Text color="secondary">{UNAVAILABLE}</Text>}
      </MetadataListItem>
      <MetadataListItem label="Coverage">
        <CoverageText coverage={coverage[source.coverage]} detail={gaps || undefined} />
      </MetadataListItem>
    </>
  );
}
