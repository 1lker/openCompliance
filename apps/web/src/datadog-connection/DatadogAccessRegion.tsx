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
    purpose: "Read log index names, filters, Standard and Flex Logs retention days, and daily rate-limit status without reading raw log contents.",
    granted: null,
  },
  {
    permission: "logs_read_archives",
    purpose: "Read configured log archive destinations (S3, Azure Blob, GCS), queries, and archive delivery health state (WORKING, FAILING, UNKNOWN).",
    granted: null,
  },
  {
    permission: "security_monitoring_rules_read",
    purpose: "List Cloud SIEM security detection rules, enabled states, rule types, and case severities.",
    granted: null,
  },
  {
    permission: "monitors_read",
    purpose: "List Datadog alerting monitors (including log, audit, and event alert monitors), active/muted status, and overall alert state.",
    granted: null,
  },
];

export function datadogSiteLabel(site: string | null): string {
  if (!site) return "Not available";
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
  const narrow = useIsNarrow();
  const rows = !configured && permissions.length === 0 ? DEFAULT_DATADOG_PERMISSIONS : permissions;

  return (
    <Region
      title="Access"
      meta={rows.length === 1 ? "1 permission" : `${rows.length} permissions`}
      description={description}
    >
      <Facts placement="page" aria-label="Credential model">
        <MetadataListItem label="Signs in with">API key and application key files on the server</MetadataListItem>
        <MetadataListItem label="Role">Custom role with four read permissions, or scoped application key</MetadataListItem>
        {configured && (
          <MetadataListItem label="Supported sites">
            US1, US3, US5, EU1, AP1, AP2, UK1, US1-FED, US2-FED
          </MetadataListItem>
        )}
      </Facts>
      {rows.length > 0 && (
        <Rows aria-label="Datadog permissions">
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
