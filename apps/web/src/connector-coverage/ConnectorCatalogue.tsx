import { useTranslation } from "react-i18next";
import { connectorText, searchText } from "../connectors/connectorText";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import type { WorkspaceAccess } from "../api";
import { connectorRowHealth } from "../connectors/connectionState";
import {
  canOpenProviderSetup, CONNECTOR_CATEGORY_LABELS, CONNECTOR_CATEGORY_ORDER, providerDisplay, type ConnectorCategory,
} from "../connectors/providerDisplay";
import { isScreenless, type ScreenlessConnectorProvider } from "../connectors/sections";
import { reconnectsOnOwnScreen, type Connector, type ConnectorProvider } from "../connectors/transport";
import type { ConnectorRow } from "../connectors/useConnectorRows";
import { CatalogueCard, EmptyState, InlineRow, Region, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";

// The inventory names the selected scope (often just "Account"). Describe the evidence within it.
const collections: Partial<Record<ConnectorProvider, string>> = {
  get github() { return connectorText("connectors.repositorySettingsAndPullRequestReviews"); },
  get google_workspace() { return connectorText("connectors.administratorVerificationAndDirectorySettings"); },
  get google_cloud() { return connectorText("connectors.projectConfigurationAndAccessPolicies"); },
  get slack() { return connectorText("connectors.workspaceMembersAndTheirAccountStatus"); },
  get email_domain() { return connectorText("connectors.publicDNSRecordsForEmailAuthentication"); },
  get azure() { return connectorText("connectors.securitySettingsAcrossSubscriptions"); },
  get aws() { return connectorText("connectors.accountSecuritySettingsAndStoragePermissions"); },
  get entra() { return connectorText("connectors.administratorAuthenticationAndRoleAssignments"); },
  get okta() { return connectorText("connectors.multiFactorAuthenticationForAdministrators"); },
  get rippling() { return connectorText("connectors.employeeRosterAndManagedDevices"); },
  get jumpcloud() { return connectorText("connectors.userAuthenticationAndDiskEncryption"); },
  get supabase() { return connectorText("connectors.organizationAccessAndProjectSettings"); },
  get vercel() { return connectorText("connectors.teamMembersOwnersAndProjectSettings"); },
  get cloudflare() { return connectorText("connectors.accountAccessTwoFactorAuthenticationAndZones"); },
  get netlify() { return connectorText("connectors.teamAccessAuditLogsAndSiteSecurity"); },
  get heroku() { return connectorText("connectors.accountAccessAndApplicationSettings"); },
  get render() { return connectorText("connectors.workspaceMembersAndServiceSettings"); },
  get digitalocean() { return connectorText("connectors.teamAccessAndCloudInfrastructureSettings"); },
  get mongodb_atlas() { return connectorText("connectors.organizationAccessAndDatabaseSecuritySettings"); },
  get intune() { return connectorText("connectors.managedDevicesAndCompliancePolicies"); },
  get jamf_pro() { return connectorText("connectors.managedMacInventoryAndDiskEncryption"); },
  get kandji() { return connectorText("connectors.deviceInventoryAndFileVaultStatus"); },
  get azure_devops() { return connectorText("connectors.repositoryPermissionsAndBranchPolicies"); },
  get bitbucket() { return connectorText("connectors.repositorySettingsAndMergeChecks"); },
  get gitlab() { return connectorText("connectors.projectSettingsAndMergeRequestApprovals"); },
  get crowdstrike_falcon() { return connectorText("connectors.endpointInventoryAndSensorHealth"); },
  get microsoft_defender_endpoint() { return connectorText("connectors.endpointInventoryAndProtectionStatus"); },
  get datadog() { return connectorText("connectors.logRetentionArchivesAndDetectionRules"); },
  get knowbe4() { return connectorText("connectors.securityTrainingEnrolmentsAndCompletion"); },
  get onepassword() { return connectorText("connectors.userAccountsAndSignInEvents"); },
  get pagerduty() { return connectorText("connectors.servicesAndIncidentResponseSettings"); },
  get bamboohr() { return connectorText("connectors.employeeDirectoryHireDatesAndDepartures"); },
  get deel() { return connectorText("connectors.peopleDirectoryStartDatesAndDepartures"); },
  get jira() { return connectorText("connectors.projectIssuesAndServiceRequests"); },
  get snyk() { return connectorText("connectors.repositoryScansAndOpenSecurityIssues"); },
  get sophos_central() { return connectorText("connectors.endpointProtectionStatus"); },
  get snowflake() { return connectorText("connectors.accountAccessUserRolesAndSignIn"); },
};

type Props = {
  access: WorkspaceAccess;
  rows: ConnectorRow[];
  query: string;
  category?: ConnectorCategory;
  onFilter: (query: string, category?: ConnectorCategory) => void;
  onConnect: (provider: ScreenlessConnectorProvider) => void;
  onReconnect: (connector: Connector) => void;
};

function connectAction(row: ConnectorRow, { onConnect, onReconnect }: Props) {
  const { provider } = row;
  const { label, setup } = providerDisplay[provider];
  if (row.kind === "inventory" && row.connector.collection === "disconnected" && !reconnectsOnOwnScreen(provider)) {
    return <Button variant="secondary" label={connectorText("connectors.reconnect")} aria-label={connectorText("connectors.reconnectDetail", { name: label })} onClick={() => onReconnect(row.connector)} />;
  }
  if (isScreenless(provider)) {
    return <Button variant="secondary" label={connectorText("connectors.connectDetail")} aria-label={connectorText("connectors.connect", { name: label })} onClick={() => onConnect(provider)} />;
  }
  if (!setup.href) return null;
  return <Button variant="secondary" label={connectorText("connectors.connectDetail")} aria-label={connectorText("connectors.connect", { name: label })} href={setup.href} />;
}

export function ConnectorCatalogue(props: Props) {
  const { t, i18n } = useTranslation("evidence-connectors");
  const { query, category, onFilter } = props;
  const language = i18n.language;
  const needle = searchText(query.trim(), language);
  const matches = props.rows.filter((row) => {
    if (connectorRowHealth(row) !== "not_configured") return false;
    const { provider } = row;
    if (!isScreenless(provider) && !canOpenProviderSetup(props.access, provider)) return false;
    const display = providerDisplay[provider];
    if (category && display.category !== category) return false;
    return !needle || [
      display.label, display.resources, CONNECTOR_CATEGORY_LABELS[display.category], collections[provider],
      provider.replaceAll("_", " "),
    ].some((value) => value && searchText(value, language).includes(needle));
  }).sort((a, b) => providerDisplay[a.provider].label.localeCompare(providerDisplay[b.provider].label, i18n.language));

  return (
    <Region title={t("connectors.availableConnectors")} actions={(
      <TextInput label={t("connectors.searchConnectors")} isLabelHidden placeholder={t("connectors.searchConnectors")} startIcon="search"
        hasClear value={query} onChange={(value) => onFilter(value, category)} />
    )}>
      <InlineRow role="group" aria-label={t("connectors.connectorCategories")}>
        {CONNECTOR_CATEGORY_ORDER.map((key) => (
          <ToggleButton key={key} label={CONNECTOR_CATEGORY_LABELS[key]} isPressed={category === key}
            onPressedChange={(pressed) => onFilter(query, pressed ? key : undefined)} />
        ))}
      </InlineRow>
      {matches.length ? (
        <TileGrid maxColumns={2} aria-label={t("connectors.availableConnectors")}>
          {matches.map((row) => {
            const { provider } = row;
            const display = providerDisplay[provider];
            return (
              <CatalogueCard
                key={provider}
                mark={<Mark kind="connector" id={provider} size="lg">{null}</Mark>}
                name={display.label}
                meta={CONNECTOR_CATEGORY_LABELS[display.category]}
                description={collections[provider] ?? display.resources}
                action={connectAction(row, props)}
              />
            );
          })}
        </TileGrid>
      ) : needle || category ? (
        <EmptyState variant="no-results" placement="region"
          action={<Button label={t("connectors.clearFilters")} variant="secondary" onClick={() => onFilter("")} />}>
          {t("connectors.noConnectorsMatch")}
        </EmptyState>
      ) : (
        <Text color="secondary">{t("connectors.noConnectorsAreAvailableToAdd")}</Text>
      )}
    </Region>
  );
}
