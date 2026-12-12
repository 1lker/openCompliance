import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { setupGuideHref } from "../connector-coverage/display";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { testHref, versionLabel } from "../test-catalog/display";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { Identifier } from "../ui/Identifier";
import { Facts, PageFailure, Region, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { useControlSectionLevel } from "./outline";

const NOT_AVAILABLE = "Not available";

/** The shipped rule a control names, found by any version the release describes. */
function entryOf(entries: TestCatalogEntry[], rule: string) {
  return entries.find((entry) => entry.versions.some((version) => version.version === rule));
}

/**
 * The automated test that checks a control: the rule and its version, the source that runs it and
 * whether that source is connected. A control with no connected source has no result to show.
 */
export default function ControlAutomatedRule({ access, rule, hasLinkedChecks = false, onAccessError }: {
  access: WorkspaceAccess;
  rule: string;
  hasLinkedChecks?: boolean;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const onAccessChange = useCallback((error?: ApiError) => { if (error) onAccessError(error); }, [onAccessError]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const entry = catalog.data ? entryOf(catalog.data.value.entries, rule) : undefined;
  const loading = catalog.status === "loading" && !catalog.data;
  const notConnected = entry?.connectorHealth === "not_configured" || entry?.connectorHealth === "revoked";
  const setup = entry ? providerDisplay[entry.provider].setup : undefined;
  const canOpenSetup = entry ? canOpenProviderSetup(access, entry.provider) : false;

  return (
    <Region title="Automated test" level={sectionLevel} headingId="control-automated-rule-heading">
      {catalog.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load the automated test."
          onRetry={() => void catalog.load()}
        />
      )}
      <Facts aria-label="Automated test details">
        <MetadataListItem label="Test">
          {entry ? (
            <TightStack>
              <Mark kind="connector" id={entry.provider}>
                <Link href={testHref(entry.ruleId)} color="primary">{entry.title}</Link>
              </Mark>
              <Text type="supporting" color="secondary">{versionLabel(rule)}</Text>
            </TightStack>
          ) : (
            <TightStack>
              <Identifier value={rule} label="rule version" />
              {catalog.data && <Text color="secondary">This release does not describe this test.</Text>}
            </TightStack>
          )}
        </MetadataListItem>
        <MetadataListItem label="Source">
          <Text as="span" color={entry ? undefined : "secondary"}>
            {loading ? "Loading" : entry ? providerDisplay[entry.provider].label : NOT_AVAILABLE}
          </Text>
        </MetadataListItem>
        <MetadataListItem label="Connection">
          {loading ? <Text as="span" color="secondary">Loading</Text>
            : entry ? (
              <TightStack>
                <ConnectorHealthText state={entry.connectorHealth} />
                {notConnected && setup && (
                  setup.href !== null ? (
                    <Text type="supporting" color="secondary">
                      {hasLinkedChecks
                        ? "Past checks stay readable; new checks need a connection."
                        : "Connect this source to run automated checks."}
                      {canOpenSetup && (
                        <>{" "}<Link href={setup.href} type="inherit" color="primary">{setup.label}</Link></>
                      )}
                    </Text>
                  ) : (
                    <Text type="supporting" color="secondary">
                      Connect an HR system and import records to run this test.{" "}
                      <Link href={setupGuideHref(entry.provider)} isExternalLink type="inherit" color="primary">Open setup guide</Link>
                    </Text>
                  )
                )}
              </TightStack>
            ) : <Text as="span" color="secondary">{NOT_AVAILABLE}</Text>}
        </MetadataListItem>
      </Facts>
    </Region>
  );
}
