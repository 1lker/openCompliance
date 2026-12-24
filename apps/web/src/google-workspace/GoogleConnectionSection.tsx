import { useTranslation } from "react-i18next";
import { connectorCount } from "../connectors/connectorText";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { DividerRows, Facts, InlineRow, MachineText, Region, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { GOOGLE_SCOPE_NAMES } from "./transport";
import type { GoogleWorkspaceStatus } from "./types";

/** Stored consent and the read-only scopes Google Workspace uses (DESIGN.md pattern 18 Access section). */
export default function GoogleConnectionSection({
  status,
  access,
  showScheduledNotSetUp = false,
  onVendorSuggestions,
}: {
  status: GoogleWorkspaceStatus;
  access: WorkspaceAccess;
  showScheduledNotSetUp?: boolean;
  /** Opens Google's consent again with vendor suggestions turned on or off; absent when nobody can start it now. */
  onVendorSuggestions?: (suggestVendors: boolean) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { grant } = status;
  const unattended = status.unattended === "available";
  const grantedSet = new Set(grant?.grantedScopes ?? []);
  const missingSet = new Set(status.missingScopes);
  const scopes = [...new Set([...status.requestedScopes, ...(grant?.grantedScopes ?? []), ...status.missingScopes])];

  const description = unattended
    ? t("providers.googleWorkspace.openComplianceKeepsAnEncryptedRefreshTokenFrom")
    : t("providers.googleWorkspace.eachCollectionNeedsAnOperatorToApproveRead");
  const rows = scopes.length > 0 && (
    <DividerRows kind="log" aria-label={t("providers.googleWorkspace.googleWorkspacePermissions")}>
      {scopes.map((scope) => {
        const state = !grant
          ? "unchecked"
          : missingSet.has(scope)
            ? "missing"
            : grantedSet.has(scope)
              ? "granted"
              : "missing";
        return (
          <TightStack key={scope}>
            <InlineRow justify="between">
              <Text weight="medium">{GOOGLE_SCOPE_NAMES[scope] ?? t("providers.googleWorkspace.readOnlyAccess")}</Text>
              <LifecycleText kind="connector_scope" state={state} />
            </InlineRow>
            <MachineText type="supporting" color="secondary">{scope}</MachineText>
          </TightStack>
        );
      })}
    </DividerRows>
  );
  // Keep the permission list available under its existing disclosure when every scope was granted.
  const allGranted = grant !== null && scopes.length > 0 && scopes.every((scope) => grantedSet.has(scope) && !missingSet.has(scope));

  return (
    <Region
      title={t("providers.common.access")}
      description={description}
    >
      <Facts placement="stack">
        <MetadataListItem label={t("providers.googleWorkspace.storedAccess")}>
          {grant ? (
            <Person
              person={grant.consentedBy}
              secondary={<>{t("providers.googleWorkspace.consented")} <DateText value={grant.consentedAt} withTime /></>}
            />
          ) : (
            <Text as="span">{t("providers.googleWorkspace.noTokenStored")}</Text>
          )}
        </MetadataListItem>
        {grant && (
          <MetadataListItem label={t("providers.googleWorkspace.vendorSuggestions")}>
            <InlineRow>
              <Text as="span">{status.suggestsVendors ? t("providers.googleWorkspace.vendorSuggestionsOn") : t("providers.googleWorkspace.vendorSuggestionsOff")}</Text>
              {onVendorSuggestions && (
                <Button
                  variant="ghost"
                  label={status.suggestsVendors
                    ? t("providers.googleWorkspace.turnOffVendorSuggestionsName")
                    : t("providers.googleWorkspace.turnOnVendorSuggestionsName")}
                  onClick={() => onVendorSuggestions(!status.suggestsVendors)}
                >
                  {status.suggestsVendors
                    ? t("providers.googleWorkspace.turnOffVendorSuggestions")
                    : t("providers.googleWorkspace.turnOnVendorSuggestions")}
                </Button>
              )}
            </InlineRow>
          </MetadataListItem>
        )}
      </Facts>
      {showScheduledNotSetUp && (
        <NotSetUp
          capability={t("providers.googleWorkspace.scheduledCollection")}
          consequence={t("providers.googleWorkspace.scheduledCollectionsWithoutABrowserCannotRunYet")}
          access={access}
          inSetupCheck={false}
        />
      )}
      {allGranted ? (
        <Collapsible
          defaultIsOpen={false}
          trigger={(
            <Text as="span" type="label" weight="semibold">
              {t("providers.googleWorkspace.allPermissionsGranted", { count: scopes.length, amount: connectorCount(scopes.length) })}
            </Text>
          )}
        >
          {rows}
        </Collapsible>
      ) : rows}
    </Region>
  );
}
