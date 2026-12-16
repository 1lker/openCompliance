import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { setupGuideHref } from "../connector-coverage/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { PagerdutyAuthMode, PagerdutyScope } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

function authModeLabel(authMode: PagerdutyAuthMode | null): string {
  if (authMode === "api_key") return connectorText("providers.pagerduty.readOnlyAPIKeyFile");
  if (authMode === "oauth_app") return connectorText("providers.pagerduty.scopedOAuthApp");
  return connectorText("providers.common.notConfigured");
}

/**
 * The PagerDuty read-only scopes and credential model.
 * Open Compliance reads credentials fresh from operator-managed server secret files and never
 * accepts or stores PagerDuty API keys or OAuth secrets in the browser.
 */
export default function PagerDutyAccessRegion({
  scopes,
  configured,
  authMode,
  credentialSource,
}: {
  scopes: readonly PagerdutyScope[];
  configured: boolean;
  authMode: PagerdutyAuthMode | null;
  credentialSource: string | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();

  return (
    <Region
      title={t("providers.common.access")}
      meta={t("providers.common.scopes", { count: scopes.length, amount: formatCount(scopes.length) })}
      description={configured
        ? t("providers.pagerduty.readOnlyPagerDutyRESTAPIV2ScopesChecked")
        : t("providers.pagerduty.configureEitherAReadOnlyGeneralAccessREST")}
      actions={(
        <ActionLink href={setupGuideHref("pagerduty")} label={t("providers.pagerduty.setupGuide")} isExternal />
      )}
    >
      {configured && (
        <Facts placement="page" aria-label={t("providers.common.credentialModel")}>
          <MetadataListItem label={t("providers.pagerduty.authentication")}>{authModeLabel(authMode)}</MetadataListItem>
          <MetadataListItem label={t("providers.pagerduty.credentialSource")}>{credentialSource ?? t("providers.pagerduty.serverSecretFile")}</MetadataListItem>
        </Facts>
      )}

      {scopes.length > 0 && (
        <Rows aria-label={t("providers.pagerduty.pagerdutyScopes")}>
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
                      {item.planGated ? t("providers.pagerduty.dependsOnPagerDutyPlanTier") : ""}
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
