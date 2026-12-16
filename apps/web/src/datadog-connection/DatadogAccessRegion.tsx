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
import type { DatadogPermission } from "./transport";

const OFFICIAL_DATADOG_SITES: Readonly<Record<string, string>> = {
  "datadoghq.com": "US1 (datadoghq.com)",
  "us3.datadoghq.com": "US3 (us3.datadoghq.com)",
  "us5.datadoghq.com": "US5 (us5.datadoghq.com)",
  "datadoghq.eu": "EU1 (datadoghq.eu)",
  "ap1.datadoghq.com": "AP1 (ap1.datadoghq.com)",
  "ap2.datadoghq.com": "AP2 (ap2.datadoghq.com)",
  "uk1.datadoghq.com": "UK1 (uk1.datadoghq.com)",
  "ddog-gov.com": "US1-FED (ddog-gov.com)",
  "us2.ddog-gov.com": "US2-FED (us2.ddog-gov.com)",
};

export const DEFAULT_DATADOG_PERMISSIONS: readonly DatadogPermission[] = [
  {
    permission: "logs_read_config",
    get purpose() { return connectorText("providers.datadog.readLogIndexNamesFiltersStandardAndFlex"); },
    granted: null,
  },
  {
    permission: "logs_read_archives",
    get purpose() { return connectorText("providers.datadog.readConfiguredLogArchiveDestinationsS3AzureBlob"); },
    granted: null,
  },
  {
    permission: "security_monitoring_rules_read",
    get purpose() { return connectorText("providers.datadog.listCloudSIEMSecurityDetectionRulesEnabledStates"); },
    granted: null,
  },
  {
    permission: "monitors_read",
    get purpose() { return connectorText("providers.datadog.listDatadogAlertingMonitorsIncludingLogAuditAnd"); },
    granted: null,
  },
];

export function datadogSiteLabel(site: string | null): string {
  if (!site) return connectorText("providers.common.notAvailable");
  const normalized = site
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\/(?:api\.)?/, "")
    .replace(/\/+$/, "");
  return OFFICIAL_DATADOG_SITES[normalized] ?? site;
}

/**
 * The Datadog read-only permissions and credential model. Uses a custom role with only the four
 * read permissions below, or an Application Key scoped to those four permissions (the built-in
 * Datadog Read Only Role grants logs_read_data and logs_read_index_data by default).
 */
export default function DatadogAccessRegion({ permissions, description, configured }: {
  permissions: readonly DatadogPermission[];
  description: string;
  configured: boolean;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const rows = !configured && permissions.length === 0 ? DEFAULT_DATADOG_PERMISSIONS : permissions;

  return (
    <Region
      title={tProvider("providers.common.access")}
      meta={tProvider("providers.common.permissionsCount", { count: rows.length, amount: formatCount(rows.length) })}
      description={description}
    >
      <Facts placement="page" aria-label={tProvider("providers.common.credentialModel")}>
        <MetadataListItem label={tProvider("providers.common.signsInWith")}>{tProvider("providers.datadog.apiKeyAndApplicationKeyFilesOnThe")}</MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.role")}>{tProvider("providers.datadog.customRoleWithFourReadPermissionsOrScoped")}</MetadataListItem>
        {configured && (
          <MetadataListItem label={tProvider("providers.datadog.supportedSites")}>
            {tProvider("providers.datadog.datadogSites")}
          </MetadataListItem>
        )}
      </Facts>
      {rows.length > 0 && (
        <Rows aria-label={tProvider("providers.datadog.datadogPermissions")}>
          {rows.map((item) => {
            const status = (
              <LifecycleText
                kind="connector_scope"
                state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
              />
            );
            return (
              <ListItem
                key={item.permission}
                label={<MachineText><BreakAtSeparators value={item.permission} /></MachineText>}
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
      )}
    </Region>
  );
}
