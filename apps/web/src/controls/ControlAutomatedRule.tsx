import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { coverageHref, setupGuideHref } from "../connector-coverage/display";
import { providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { testHref, versionLabel } from "../test-catalog/display";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { Identifier } from "../ui/Identifier";
import { Facts, Region, TightStack } from "../ui/layout";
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
export default function ControlAutomatedRule({ access, rule, onAccessError }: {
  access: WorkspaceAccess;
  rule: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const onAccessChange = useCallback((error?: ApiError) => { if (error) onAccessError(error); }, [onAccessError]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const entry = catalog.data ? entryOf(catalog.data.value.entries, rule) : undefined;
  const loading = catalog.status === "loading" && !catalog.data;
  const notConnected = entry?.connectorHealth === "not_configured";
  const setup = entry ? providerDisplay[entry.provider].setup : undefined;

  return (
    <Region title="Automated test" level={sectionLevel} headingId="control-automated-rule-heading">
      {catalog.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load the automated test."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void catalog.load()} />}
        />
      )}
      <Facts aria-label="Automated test details">
        <MetadataListItem label="Test">
          {entry ? (
            <TightStack>
              <Mark kind="connector" id={entry.provider}>
                <Link href={testHref(entry.ruleId)} hasUnderline>{entry.title}</Link>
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
          <TightStack>
            <Text as="span" color={entry ? undefined : "secondary"}>
              {loading ? "Loading" : entry ? providerDisplay[entry.provider].label : NOT_AVAILABLE}
            </Text>
            {entry && <Link href={coverageHref(entry.provider)} hasUnderline>What {providerDisplay[entry.provider].label} would test</Link>}
          </TightStack>
        </MetadataListItem>
        <MetadataListItem label="Connection">
          {loading ? <Text as="span" color="secondary">Loading</Text>
            : entry ? (
              <TightStack>
                <ConnectorHealthText state={entry.connectorHealth} />
                {notConnected && setup && (
                  setup.href !== null ? (
                    <Text color="secondary">
                      No result can be recorded until it is connected. <Link href={setup.href} hasUnderline>{setup.label}</Link>
                    </Text>
                  ) : (
                    <Text color="secondary">
                      Connect an HR system and import screening or training records to run this test.{" "}
                      <Link href={setupGuideHref(entry.provider)} isExternalLink hasUnderline>Open setup guide</Link>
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
