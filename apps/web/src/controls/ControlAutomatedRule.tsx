import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { coverageHref } from "../connector-coverage/display";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { providerDisplay } from "../connectors/providerDisplay";
import { testHref, versionLabel } from "../test-catalog/display";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { Identifier } from "../ui/Identifier";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { reachesSection } from "../workspace-session/capabilities";

const NOT_AVAILABLE = "Not available";

/** The shipped rule a control names, found by any version the release describes. */
function entryOf(entries: TestCatalogEntry[], rule: string) {
  return entries.find((entry) => entry.versions.some((version) => version.version === rule));
}

/**
 * The automated test that checks a control: the rule and its version, the source that runs it and
 * whether that source is connected. A control with no connected source has no result to show. A
 * member who may not read the test catalogue sees the rule alone.
 */
export default function ControlAutomatedRule({ access, rule, onAccessError }: {
  access: WorkspaceAccess;
  rule: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  return reachesSection(access, "testCatalog")
    ? <CatalogedRule access={access} rule={rule} onAccessError={onAccessError} />
    : <RuleFacts rule={rule} />;
}

function RuleFacts({ rule }: { rule: string }) {
  return (
    <VStack as="section" aria-labelledby="control-automated-rule-heading" gap={2}>
      <Heading level={3} id="control-automated-rule-heading">Automated test</Heading>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Test"><Identifier value={rule} label="rule version" /></MetadataListItem>
      </MetadataList>
    </VStack>
  );
}

function CatalogedRule({ access, rule, onAccessError }: {
  access: WorkspaceAccess;
  rule: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const onAccessChange = useCallback((error?: ApiError) => { if (error) onAccessError(error); }, [onAccessError]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const entry = catalog.data ? entryOf(catalog.data.value.entries, rule) : undefined;
  const loading = catalog.status === "loading" && !catalog.data;
  const notConnected = entry?.connectorHealth === "not_configured";
  const setup = entry ? providerDisplay[entry.provider].setup : undefined;

  return (
    <VStack as="section" aria-labelledby="control-automated-rule-heading" gap={2}>
      <Heading level={3} id="control-automated-rule-heading">Automated test</Heading>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Test">
          {entry ? (
            <VStack gap={1}>
              <Link href={testHref(entry.ruleId)} hasUnderline>{entry.title}</Link>
              <Text type="supporting" color="secondary">{versionLabel(rule)}</Text>
            </VStack>
          ) : (
            <VStack gap={1}>
              <Identifier value={rule} label="rule version" />
              {catalog.data && <Text type="supporting" color="secondary">This release does not describe this test.</Text>}
            </VStack>
          )}
        </MetadataListItem>
        <MetadataListItem label="Source">
          <VStack gap={1}>
            <Text as="span" color={entry ? undefined : "secondary"}>
              {loading ? "Loading" : entry ? providerDisplay[entry.provider].label : NOT_AVAILABLE}
            </Text>
            {entry && <Link href={coverageHref(entry.provider)} hasUnderline>What {providerDisplay[entry.provider].label} would test</Link>}
          </VStack>
        </MetadataListItem>
        <MetadataListItem label="Connection">
          {loading ? <Text as="span" color="secondary">Loading</Text>
            : entry ? (
              <VStack gap={1}>
                <ConnectorHealthText state={entry.connectorHealth} />
                {notConnected && setup && (
                  <Text type="supporting" color="secondary">
                    No result can be recorded until it is connected. <Link href={setup.href} hasUnderline>{setup.label}</Link>
                  </Text>
                )}
              </VStack>
            ) : <Text as="span" color="secondary">{NOT_AVAILABLE}</Text>}
        </MetadataListItem>
      </MetadataList>
      {catalog.status === "error" && (
        <Button label="Retry loading the test" variant="secondary" onClick={() => void catalog.load()} />
      )}
    </VStack>
  );
}
