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
  overlapping_settings: "overlapping test settings",
};

const settingListFormat = new Intl.ListFormat("en", { type: "conjunction" });

function formatReason(
  reason: CheckSource["coverageReasons"][number],
  unsetSettings?: readonly string[],
  overlappingSettings?: readonly string[],
): string {
  if (reason === "setting_not_set" && unsetSettings && unsetSettings.length > 0) {
    return unsetSettings.length === 1
      ? `${unsetSettings[0]} is not set`
      : `${settingListFormat.format(unsetSettings)} are not set`;
  }
  if (reason === "overlapping_settings" && overlappingSettings && overlappingSettings.length > 0) {
    return overlappingSettings.length === 1
      ? `${overlappingSettings[0]} has overlapping values`
      : `${settingListFormat.format(overlappingSettings)} overlap`;
  }
  return reasons[reason];
}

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
      <TightStack>
        <Text>{subject}</Text>
        <Text type="supporting" color="secondary">
          Self-reported through the API token <bdi>{source.tokenName}</bdi>
        </Text>
      </TightStack>
    </MetadataListItem>
  );
}

type SourceNoun = { label: string; identifier: boolean };

const repositoryNoun: SourceNoun = { label: "Repository", identifier: true };

const sourceNouns: Record<CheckSource["provider"], SourceNoun> = {
  github: repositoryNoun,
  azure_devops: repositoryNoun,
  bitbucket: repositoryNoun,
  gitlab: repositoryNoun,
  google_workspace: { label: "Google Workspace tenant", identifier: false },
  google_cloud: { label: "Google Cloud project", identifier: false },
  slack: { label: "Slack workspace", identifier: false },
  email_domain: { label: "Email domain", identifier: false },
  azure: { label: "Azure subscription", identifier: false },
  aws: { label: "AWS account", identifier: false },
  entra: { label: "Microsoft Entra tenant", identifier: false },
  okta: { label: "Okta org", identifier: false },
  rippling: { label: "Rippling company", identifier: false },
  jumpcloud: { label: "JumpCloud organization", identifier: false },
  supabase: { label: "Supabase organization", identifier: false },
  vercel: { label: "Vercel team", identifier: false },
  cloudflare: { label: "Cloudflare account", identifier: false },
  netlify: { label: "Netlify team", identifier: false },
  heroku: { label: "Heroku account", identifier: false },
  render: { label: "Render workspace", identifier: false },
  digitalocean: { label: "DigitalOcean team", identifier: false },
  mongodb_atlas: { label: "MongoDB Atlas organization", identifier: false },
  intune: { label: "Microsoft Intune tenant", identifier: false },
  jamf_pro: { label: "Jamf Pro server", identifier: false },
  kandji: { label: "Kandji (Iru) tenant", identifier: false },
  crowdstrike_falcon: { label: "CrowdStrike Falcon tenant", identifier: false },
  microsoft_defender_endpoint: { label: "Microsoft Defender for Endpoint tenant", identifier: false },
  datadog: { label: "Datadog site", identifier: false },
  knowbe4: { label: "KnowBe4 account", identifier: false },
  onepassword: { label: "1Password account", identifier: false },
  pagerduty: { label: "PagerDuty account", identifier: false },
  bamboohr: { label: "BambooHR company", identifier: false },
  deel: { label: "Deel organization", identifier: false },
  jira: { label: "Jira Cloud site", identifier: false },
  linear: { label: "Linear workspace", identifier: false },
  snyk: { label: "Snyk organization", identifier: false },
  sophos_central: { label: "Sophos Central tenant", identifier: false },
  snowflake: { label: "Snowflake account", identifier: false },
  tenable_vm: { label: "Tenable VM deployment", identifier: false },
  qualys_vmdr: { label: "Qualys VMDR platform", identifier: false },
  fleet: { label: "Fleet server", identifier: false },
  people_joins: { label: "People joins", identifier: false },
};

/** The noun a source is known by, and whether its name is a machine identifier users copy. */
export function sourceNoun(source: CheckSource | null | undefined): SourceNoun {
  return source ? sourceNouns[source.provider] : repositoryNoun;
}

/**
 * A single-source check: the source by its own noun, the connector's health and
 * the coverage of that one source, without a count.
 */
export function CheckSourceFacts({
  check,
  access,
  omitSubject = false,
}: {
  check: Check;
  access?: WorkspaceAccess;
  omitSubject?: boolean;
}) {
  const reported = check.selfReported;
  if (reported) {
    return (
      <>
        {!omitSubject && <MetadataListItem label="Subject"><Text>{check.repository}</Text></MetadataListItem>}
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
  const location = omitSubject ? null : (
    <MetadataListItem label={noun.label}>
      {noun.identifier ? <Code>{check.repository}</Code> : <Text>{source?.targetName ?? check.repository}</Text>}
    </MetadataListItem>
  );
  if (!source) return location;
  const gaps = source.coverageReasons
    .map((reason) => formatReason(reason, source.unsetSettings, source.overlappingSettings))
    .join(", ");
  const hasSettingsGap = (source.coverageReasons.includes("setting_not_set") && (source.unsetSettings?.length ?? 0) > 0)
    || (source.coverageReasons.includes("overlapping_settings") && (source.overlappingSettings?.length ?? 0) > 0);
  const settingsHref = access
    && changesSettings(access)
    && hasSettingsGap
    && source.ruleId
    ? testRecordHref(source.ruleId, "settings")
    : undefined;
  return (
    <>
      {location}
      {source.health && (
        <MetadataListItem label="Connection">
          <ConnectorHealthText state={source.health} />
        </MetadataListItem>
      )}
      <MetadataListItem label="Coverage">
        {settingsHref ? (
          <TightStack>
            <CoverageText coverage={coverage[source.coverage]} detail={gaps || undefined} />
            <Link href={settingsHref} color="inherit" hasUnderline>Open test settings</Link>
          </TightStack>
        ) : (
          <CoverageText coverage={coverage[source.coverage]} detail={gaps || undefined} />
        )}
      </MetadataListItem>
    </>
  );
}
