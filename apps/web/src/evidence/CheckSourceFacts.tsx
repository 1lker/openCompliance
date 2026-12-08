import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check, CheckSource, SelfReportedSource, WorkspaceAccess } from "../api";
import { testRecordHref } from "../test-catalog/route";
import { changesSettings } from "../test-catalog/TestSettings";
import { TightStack } from "../ui/layout";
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
  setting_not_set: "test setting not set",
};

const settingListFormat = new Intl.ListFormat("en", { type: "conjunction" });

function formatReason(reason: CheckSource["coverageReasons"][number], unsetSettings?: readonly string[]): string {
  if (reason === "setting_not_set" && unsetSettings && unsetSettings.length > 0) {
    return unsetSettings.length === 1
      ? `${unsetSettings[0]} is not set`
      : `${settingListFormat.format(unsetSettings)} are not set`;
  }
  return reasons[reason];
}

const UNAVAILABLE = "Not available";

const selfReportedCoverage: Record<string, Coverage> = {
  complete: "covered",
  incomplete: "partial",
  not_stated: "not_assessed",
};

/** What a list row says about a check a script reported, beside or in place of a repository. */
export const SELF_REPORTED = "Self-reported";

/**
 * What a list row shows where a connector check shows its repository: a self-reported check shows its
 * subject as plain text, then says a script reported it.
 */
export function checkSubjectText(check: { repository: string; selfReported?: unknown }): string {
  return check.selfReported ? `${check.repository} · ${SELF_REPORTED}` : check.repository;
}

/** Where a connector check names its repository: the subject a script reported on, and the API token it used. */
export function SelfReportedSubject({ subject, source }: { subject: string; source: SelfReportedSource }) {
  return (
    <MetadataListItem label="Subject">
      <Text>{subject} · Self-reported through the API token <bdi>{source.tokenName}</bdi></Text>
    </MetadataListItem>
  );
}

/** The noun a source is known by, and whether its name is a machine identifier users copy. */
function sourceNoun(source: CheckSource | null | undefined): { label: string; identifier: boolean } {
  if (source?.provider === "google_workspace") return { label: "Google Workspace tenant", identifier: false };
  if (source?.provider === "slack") return { label: "Slack workspace", identifier: false };
  if (source?.provider === "azure") return { label: "Azure subscription", identifier: false };
  if (source?.provider === "aws") return { label: "AWS account", identifier: false };
  if (source?.provider === "entra") return { label: "Microsoft Entra tenant", identifier: false };
  if (source?.provider === "okta") return { label: "Okta org", identifier: false };
  if (source?.provider === "rippling") return { label: "Rippling company", identifier: false };
  if (source?.provider === "jumpcloud") return { label: "JumpCloud organization", identifier: false };
  if (source?.provider === "supabase") return { label: "Supabase organization", identifier: false };
  if (source?.provider === "vercel") return { label: "Vercel team", identifier: false };
  if (source?.provider === "cloudflare") return { label: "Cloudflare account", identifier: false };
  if (source?.provider === "netlify") return { label: "Netlify team", identifier: false };
  if (source?.provider === "heroku") return { label: "Heroku account", identifier: false };
  if (source?.provider === "render") return { label: "Render workspace", identifier: false };
  if (source?.provider === "digitalocean") return { label: "DigitalOcean team", identifier: false };
  if (source?.provider === "mongodb_atlas") return { label: "MongoDB Atlas organization", identifier: false };
  if (source?.provider === "intune") return { label: "Microsoft Intune tenant", identifier: false };
  if (source?.provider === "jamf_pro") return { label: "Jamf Pro server", identifier: false };
  if (source?.provider === "crowdstrike_falcon") return { label: "CrowdStrike Falcon tenant", identifier: false };
  if (source?.provider === "microsoft_defender_endpoint") return { label: "Microsoft Defender for Endpoint tenant", identifier: false };
  return { label: "Repository", identifier: true };
}

/**
 * A single-source check: the source by its own noun, the connector's health and
 * the coverage of that one source, without a count.
 */
export function CheckSourceFacts({ check, access }: { check: Check; access?: WorkspaceAccess }) {
  const reported = check.selfReported;
  if (reported) {
    return (
      <>
        <MetadataListItem label="Subject"><Text>{check.repository}</Text></MetadataListItem>
        <MetadataListItem label="Source">
          <Text>Self-reported through the API token <bdi>{reported.tokenName}</bdi></Text>
        </MetadataListItem>
        <MetadataListItem label="Coverage">
          <CoverageText coverage={selfReportedCoverage[reported.coverage] ?? "not_assessed"} detail={reported.coverageReason ?? undefined} />
        </MetadataListItem>
      </>
    );
  }
  const source = check.source;
  const noun = sourceNoun(source);
  const location = (
    <MetadataListItem label={noun.label}>
      {noun.identifier ? <Code>{check.repository}</Code> : <Text>{source?.targetName ?? check.repository}</Text>}
    </MetadataListItem>
  );
  if (!source) return location;
  const gaps = source.coverageReasons.map((reason) => formatReason(reason, source.unsetSettings)).join(", ");
  const settingsHref = access
    && changesSettings(access)
    && source.coverageReasons.includes("setting_not_set")
    && source.ruleId
    && (source.unsetSettings?.length ?? 0) > 0
    ? testRecordHref(source.ruleId, "settings")
    : undefined;
  return (
    <>
      {location}
      <MetadataListItem label="Connection">
        {source.health ? <ConnectorHealthText state={source.health} /> : <Text color="secondary">{UNAVAILABLE}</Text>}
      </MetadataListItem>
      <MetadataListItem label="Coverage">
        {settingsHref ? (
          <TightStack>
            <CoverageText coverage={coverage[source.coverage]} detail={gaps || undefined} />
            <Link href={settingsHref} hasUnderline>Open test settings</Link>
          </TightStack>
        ) : (
          <CoverageText coverage={coverage[source.coverage]} detail={gaps || undefined} />
        )}
      </MetadataListItem>
    </>
  );
}
