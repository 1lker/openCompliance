import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { setupGuideHref } from "../connector-coverage/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { ContentStack, Facts, MachineText, Region, Rows, SettingCode, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { PagerdutyAuthMode, PagerdutyRegion, PagerdutyScope } from "./transport";

export function authModeLabel(authMode: PagerdutyAuthMode | null): string {
  if (authMode === "api_key") return "Read-only API key file";
  if (authMode === "oauth_app") return "Scoped OAuth app";
  return "Not configured";
}

export function regionLabel(region: PagerdutyRegion | null): string {
  if (region === "eu") return "Europe (api.eu.pagerduty.com)";
  if (region === "us") return "United States (api.pagerduty.com)";
  return "Not configured";
}

/**
 * The PagerDuty read-only scopes, credential model, and server setup instructions.
 * Open Compliance reads credentials fresh from operator-managed server secret files and never
 * accepts or stores PagerDuty API keys or OAuth secrets in the browser.
 */
export default function PagerDutyAccessRegion({
  scopes,
  configured,
  authMode,
  credentialSource,
  region,
}: {
  scopes: readonly PagerdutyScope[];
  configured: boolean;
  authMode: PagerdutyAuthMode | null;
  credentialSource: string | null;
  region: PagerdutyRegion | null;
}) {
  const narrow = useIsNarrow();

  return (
    <Region
      title="Access"
      meta={scopes.length === 1 ? "1 scope" : `${scopes.length} scopes`}
      description={configured
        ? "Read-only PagerDuty REST API v2 scopes checked by Open Compliance. Credentials are read fresh from a server secret file on each run and are never entered in the browser."
        : "Configure either a read-only General Access REST API key file or a Scoped OAuth 2.0 Private App on the server. Every request is read-only GET; no secret is entered in the browser."}
      actions={(
        <Link href={setupGuideHref("pagerduty")} isExternalLink hasUnderline>
          Setup guide
        </Link>
      )}
    >
      {configured ? (
        <Facts placement="page" aria-label="Credential model">
          <MetadataListItem label="Authentication">{authModeLabel(authMode)}</MetadataListItem>
          <MetadataListItem label="Credential source">{credentialSource ?? "Server secret file"}</MetadataListItem>
          <MetadataListItem label="Service region">{regionLabel(region)}</MetadataListItem>
        </Facts>
      ) : (
        <ContentStack aria-label="Server configuration">
          <Text color="secondary">
            Set <SettingCode value="OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE" /> and optional{" "}
            <SettingCode value="OPEN_COMPLIANCE_PAGERDUTY_REGION" /> (<MachineText as="span">us</MachineText> or{" "}
            <MachineText as="span">eu</MachineText>), then choose one credential mode:
          </Text>
          <TightStack>
            <Text color="secondary">
              Read-only General Access API key: set <SettingCode value="OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE" />{" "}
              (optional <SettingCode value="OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN" />).
            </Text>
            <Text color="secondary">
              Scoped OAuth 2.0 Private App: set <SettingCode value="OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN" />,{" "}
              <SettingCode value="OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID" />, and{" "}
              <SettingCode value="OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE" /> with the read-only scopes below.
            </Text>
          </TightStack>
        </ContentStack>
      )}

      {scopes.length > 0 && (
        <Rows aria-label="PagerDuty scopes">
          {scopes.map((item) => {
            const status = <LifecycleText kind="pagerduty_scope" state={item.state} />;
            return (
              <ListItem
                key={item.scope}
                label={<MachineText><BreakAtSeparators value={item.scope} /></MachineText>}
                description={(
                  <TightStack>
                    <Text color="secondary">
                      {item.purpose}
                      {item.planGated ? " Depends on PagerDuty plan tier." : ""}
                    </Text>
                    {narrow && status}
                  </TightStack>
                )}
                endContent={narrow ? undefined : status}
              />
            );
          })}
        </Rows>
      )}
    </Region>
  );
}
