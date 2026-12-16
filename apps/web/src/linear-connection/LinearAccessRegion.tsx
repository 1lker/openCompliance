import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { LinearAuthMode, LinearScope } from "./transport";

const REQUIRED_LINEAR_SCOPES: readonly LinearScope[] = [
  {
    scope: "read",
    get purpose() { return connectorText("providers.linear.readOnlyGraphQLAccessToWorkspaceIdentityAccessible"); },
    granted: null,
  },
];

function authModeLabel(authMode: LinearAuthMode | null): string {
  if (authMode === "oauth_app") return connectorText("providers.linear.oauth20ClientCredentials");
  if (authMode === "token_file") return connectorText("providers.common.oauth20BearerToken");
  return connectorText("providers.common.notConfigured");
}

/**
 * The Linear read-only OAuth scope, authentication mode, private-team visibility, and plan support.
 */
export default function LinearAccessRegion({
  scopes,
  description,
  configured,
  authMode,
}: {
  scopes: readonly LinearScope[];
  description: string;
  configured: boolean;
  authMode: LinearAuthMode | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const displayedScopes = scopes.length > 0 ? scopes : REQUIRED_LINEAR_SCOPES;

  return (
    <Region
      title={t("providers.common.access")}
      meta={t("providers.common.scopes", { count: displayedScopes.length, amount: formatCount(displayedScopes.length) })}
      description={description}
    >
      {configured && (
        <Facts placement="page" aria-label={t("providers.common.credentialModel")}>
          <MetadataListItem label={t("providers.common.signsInWith")}>{authModeLabel(authMode)}</MetadataListItem>
          <MetadataListItem label={t("providers.linear.planSupport")}>{t("providers.linear.everyLinearPlanIncludingFree")}</MetadataListItem>
        </Facts>
      )}
      <Rows aria-label={t("providers.linear.linearScopes")}>
        {displayedScopes.map((item) => {
          const status = (
            <LifecycleText
              kind="connector_scope"
              state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
            />
          );
          return (
            <ListItem
              key={item.scope}
              label={<MachineText><BreakAtSeparators value={item.scope} /></MachineText>}
              description={(
                <TightStack>
                  <Text color="secondary">{item.purpose}</Text>
                  {narrow && status}
                </TightStack>
              )}
              endContent={narrow ? undefined : status}
            />
          );
        })}
      </Rows>
      <Text color="secondary">
        {authMode === "oauth_app"
          ? t("providers.linear.grantTheOAuthAppAccessToEachConfigured")
          : authMode === "token_file"
            ? t("providers.linear.grantTheTokenAccessToEachConfiguredPrivate")
            : t("providers.linear.worksOnEveryLinearPlanIncludingFreePrivate")}
      </Text>
    </Region>
  );
}
