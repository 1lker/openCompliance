import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { i18n } from "../i18n";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check, CheckSource, SelfReportedSource, WorkspaceAccess } from "../api";
import { connectorFixHref, isSourceGap, ResultLimitation } from "../connectors/ResultSource";
import { testRecordHref } from "../test-catalog/route";
import { changesSettings } from "../test-catalog/TestSettings";
import { MachineText, TightStack } from "../ui/layout";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { ActionLink } from "../ui/layout/ActionLink";

const coverage: Record<CheckSource["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const reasons: Record<CheckSource["coverageReasons"][number], string> = {
  get missing_permission() { return translate("missingPermission"); },
  get pagination_gap() { return translate("paginationGap"); },
  get rate_limit() { return translate("rateLimit"); },
  get source_unavailable() { return translate("sourceUnavailable"); },
  get out_of_licence() { return translate("outOfLicence"); },
  get unconfirmed_roster() { return translate("undecidedRosterDifference"); },
  get setting_not_set() { return translate("testSettingNotSet"); },
  get overlapping_settings() { return translate("overlappingTestSettings"); },
};



function formatReason(
  reason: CheckSource["coverageReasons"][number],
  unsetSettings?: readonly string[],
  overlappingSettings?: readonly string[],
): string {
  const settingListFormat = new Intl.ListFormat(i18n.language, { type: "conjunction" });
  if (reason === "setting_not_set" && unsetSettings && unsetSettings.length > 0) {
    return unsetSettings.length === 1
      ? translate("unsetSetting", { value: unsetSettings[0] })
      : translate("unsetSettings", { value: settingListFormat.format(unsetSettings) });
  }
  if (reason === "overlapping_settings" && overlappingSettings && overlappingSettings.length > 0) {
    return overlappingSettings.length === 1
      ? translate("overlappingValue", { value: overlappingSettings[0] })
      : translate("overlappingSettings", { value: settingListFormat.format(overlappingSettings) });
  }
  return reasons[reason];
}

function settingsLink(source: CheckSource, access?: WorkspaceAccess) {
  const hasSettingsGap = (source.coverageReasons.includes("setting_not_set") && (source.unsetSettings?.length ?? 0) > 0)
    || (source.coverageReasons.includes("overlapping_settings") && (source.overlappingSettings?.length ?? 0) > 0);
  return access
    && changesSettings(access)
    && hasSettingsGap
    && source.ruleId
    ? testRecordHref(source.ruleId, "settings")
    : undefined;
}

/** A peek omits Properties entirely when the row and result already say everything. */
export function checkGap(check: Check, access: WorkspaceAccess) {
  const { source, selfReported } = check;
  if (selfReported) {
    return (
      <MetadataListItem label={translate("source")}>
        <TightStack>
          <Text>{translate("selfReportedThroughTheAPIToken")} <bdi>{selfReported.tokenName}</bdi></Text>
          {selfReported.coverageReason && <Text color="secondary">{selfReported.coverageReason}</Text>}
        </TightStack>
      </MetadataListItem>
    );
  }
  if (!source || source.coverage === "complete" || !source.coverageReasons.length) return null;
  const detail = source.coverageReasons
    .map((reason) => formatReason(reason, source.unsetSettings, source.overlappingSettings))
    .join(", ");
  const settingsHref = settingsLink(source, access);
  return (
    <MetadataListItem label={translate("source")}>
      <TightStack>
        {source.coverageReasons.some(isSourceGap) ? (
          <ResultLimitation
            provider={source.provider}
            reasons={source.coverageReasons}
            detail={detail}
            href={connectorFixHref(access, source.provider)}
          />
        ) : <Text>{detail}</Text>}
        {settingsHref && <ActionLink isFlush href={settingsHref} label={translate("openTestSettings")} />}
      </TightStack>
    </MetadataListItem>
  );
}

const selfReportedCoverage: Record<string, Coverage> = {
  complete: "covered",
  incomplete: "partial",
  not_stated: "not_assessed",
};

/** What a list row says about a check a script reported, beside or in place of a repository. */
function SelfReportedLabel() {
  const { t } = useTranslation("controls-frameworks");
  return <>{t("selfReported")}</>;
}

export const SELF_REPORTED = <SelfReportedLabel />;

/**
 * What a list row shows where a connector check shows its repository: a self-reported check shows its
 * subject as plain text, then says a script reported it.
 */
export function checkSubjectText(check: { repository: string; selfReported?: unknown }): string {
  return check.selfReported ? `${check.repository} · ${translate("selfReported")}` : check.repository;
}

/** Where a connector check names its repository: the subject a script reported on, and the API token it used. */
export function SelfReportedSubject({ subject, source }: { subject: string; source: SelfReportedSource }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <MetadataListItem label={t("subject")}>
      <TightStack>
        <Text>{subject}</Text>
        <Text type="supporting" color="secondary">
          {t("selfReportedThroughTheAPIToken")} <bdi>{source.tokenName}</bdi>
        </Text>
      </TightStack>
    </MetadataListItem>
  );
}

type SourceNoun = { label: string; identifier: boolean };

const repositoryNoun: SourceNoun = { get label() { return translate("repository"); }, identifier: true };

const sourceNouns: Record<CheckSource["provider"], SourceNoun> = {
  github: repositoryNoun,
  azure_devops: repositoryNoun,
  bitbucket: repositoryNoun,
  gitlab: repositoryNoun,
  google_workspace: { get label() { return translate("googleWorkspaceTenant"); }, identifier: false },
  google_cloud: { get label() { return translate("googleCloudProject"); }, identifier: false },
  slack: { get label() { return translate("slackWorkspace"); }, identifier: false },
  email_domain: { get label() { return translate("emailDomain"); }, identifier: false },
  azure: { get label() { return translate("azureSubscription"); }, identifier: false },
  aws: { get label() { return translate("awsAccount"); }, identifier: false },
  entra: { get label() { return translate("microsoftEntraTenant"); }, identifier: false },
  okta: { get label() { return translate("oktaOrg"); }, identifier: false },
  rippling: { get label() { return translate("ripplingCompany"); }, identifier: false },
  jumpcloud: { get label() { return translate("jumpcloudOrganization"); }, identifier: false },
  supabase: { get label() { return translate("supabaseOrganization"); }, identifier: false },
  vercel: { get label() { return translate("vercelTeam"); }, identifier: false },
  cloudflare: { get label() { return translate("cloudflareAccount"); }, identifier: false },
  netlify: { get label() { return translate("netlifyTeam"); }, identifier: false },
  heroku: { get label() { return translate("herokuAccount"); }, identifier: false },
  render: { get label() { return translate("renderWorkspace"); }, identifier: false },
  digitalocean: { get label() { return translate("digitaloceanTeam"); }, identifier: false },
  mongodb_atlas: { get label() { return translate("mongodbAtlasOrganization"); }, identifier: false },
  intune: { get label() { return translate("microsoftIntuneTenant"); }, identifier: false },
  jamf_pro: { get label() { return translate("jamfProServer"); }, identifier: false },
  kandji: { get label() { return translate("kandjiIruTenant"); }, identifier: false },
  crowdstrike_falcon: { get label() { return translate("crowdstrikeFalconTenant"); }, identifier: false },
  microsoft_defender_endpoint: { get label() { return translate("microsoftDefenderForEndpointTenant"); }, identifier: false },
  datadog: { get label() { return translate("datadogSite"); }, identifier: false },
  knowbe4: { get label() { return translate("knowbe4Account"); }, identifier: false },
  onepassword: { get label() { return translate("label1passwordAccount"); }, identifier: false },
  pagerduty: { get label() { return translate("pagerdutyAccount"); }, identifier: false },
  bamboohr: { get label() { return translate("bamboohrCompany"); }, identifier: false },
  deel: { get label() { return translate("deelOrganization"); }, identifier: false },
  jira: { get label() { return translate("jiraCloudSite"); }, identifier: false },
  linear: { get label() { return translate("linearWorkspace"); }, identifier: false },
  snyk: { get label() { return translate("snykOrganization"); }, identifier: false },
  sophos_central: { get label() { return translate("sophosCentralTenant"); }, identifier: false },
  snowflake: { get label() { return translate("snowflakeAccount"); }, identifier: false },
  tenable_vm: { get label() { return translate("tenableVMDeployment"); }, identifier: false },
  qualys_vmdr: { get label() { return translate("qualysVMDRPlatform"); }, identifier: false },
  fleet: { get label() { return translate("fleetServer"); }, identifier: false },
  personio: { get label() { return translate("personioAccount"); }, identifier: false },
  auth0: { get label() { return translate("auth0Tenant"); }, identifier: false },
  tailscale: { get label() { return translate("tailscaleTailnet"); }, identifier: false },
  sentinelone: { get label() { return translate("sentineloneConsole"); }, identifier: false },
  oci: { get label() { return translate("ociTenancy"); }, identifier: false },
  anthropic: { get label() { return translate("anthropicOrganization"); }, identifier: false },
  openai: { get label() { return translate("openaiOrganization"); }, identifier: false },
  clerk: { get label() { return translate("clerkInstance"); }, identifier: false },
  kubernetes: { get label() { return translate("kubernetesCluster"); }, identifier: false },
  sentry: { get label() { return translate("sentryOrganization"); }, identifier: false },
  posthog: { get label() { return translate("posthogProject"); }, identifier: false },
  notion: { get label() { return translate("notionWorkspace"); }, identifier: false },
  confluence: { get label() { return translate("confluenceSite"); }, identifier: false },
  zendesk: { get label() { return translate("zendeskAccount"); }, identifier: false },
  people_joins: { get label() { return translate("peopleJoins"); }, identifier: false },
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
  omitHealth = false,
  omitGaps = false,
}: {
  check: Check;
  access?: WorkspaceAccess;
  omitSubject?: boolean;
  /** The page already says what is wrong with the connection, with a link to it. */
  omitHealth?: boolean;
  /** The page already says why the source could not be read in full, so the coverage fact names only its state. */
  omitGaps?: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const reported = check.selfReported;
  if (reported) {
    return (
      <>
        {!omitSubject && <MetadataListItem label={t("subject")}><Text>{check.repository}</Text></MetadataListItem>}
        <MetadataListItem label={t("source")}>
          <Text>{t("selfReportedThroughTheAPIToken")} <bdi>{reported.tokenName}</bdi></Text>
        </MetadataListItem>
        <MetadataListItem label={t("coverage")}>
          <CoverageText coverage={selfReportedCoverage[reported.coverage] ?? "not_assessed"} detail={reported.coverageReason ?? undefined} />
        </MetadataListItem>
      </>
    );
  }
  const source = check.source;
  const noun = sourceNoun(source);
  const location = omitSubject ? null : (
    <MetadataListItem label={noun.label}>
      {noun.identifier ? <MachineText>{check.repository}</MachineText> : <Text>{source?.targetName ?? check.repository}</Text>}
    </MetadataListItem>
  );
  if (!source) return location;
  const gaps = omitGaps ? "" : source.coverageReasons
    .map((reason) => formatReason(reason, source.unsetSettings, source.overlappingSettings))
    .join(", ");
  const settingsHref = settingsLink(source, access);
  return (
    <>
      {location}
      {source.health && !omitHealth && (
        <MetadataListItem label={t("connection")}>
          <ConnectorHealthText state={source.health} />
        </MetadataListItem>
      )}
      <MetadataListItem label={t("coverage")}>
        {settingsHref ? (
          <TightStack>
            <CoverageText coverage={coverage[source.coverage]} detail={gaps || undefined} />
            <ActionLink isFlush href={settingsHref} label={t("openTestSettings")} />
          </TightStack>
        ) : (
          <CoverageText coverage={coverage[source.coverage]} detail={gaps || undefined} />
        )}
      </MetadataListItem>
    </>
  );
}
