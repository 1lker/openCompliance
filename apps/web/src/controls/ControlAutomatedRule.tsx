import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { setupGuide } from "../connector-coverage/display";
import { GuideTextLinks } from "../ui/GuideLinks";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { setupActionLabel, testHref, versionLabel } from "../test-catalog/display";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { Identifier } from "../ui/Identifier";
import { Facts, PageFailure, Region, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { useControlSectionLevel } from "./outline";


/** The shipped rule a control names, found by its current or an earlier version. */
function entryOf(entries: TestCatalogEntry[], rule: string) {
  return entries.find((entry) => entry.version === rule || entry.earlierVersions.includes(rule));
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
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const onAccessChange = useCallback((error?: ApiError) => { if (error) onAccessError(error); }, [onAccessError]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const entry = catalog.data ? entryOf(catalog.data.value.entries, rule) : undefined;
  const loading = catalog.status === "loading" && !catalog.data;
  const notConnected = entry?.connectorHealth === "not_configured" || entry?.connectorHealth === "revoked";
  const provider = entry ? providerDisplay[entry.provider] : undefined;
  const canOpenSetup = entry ? canOpenProviderSetup(access, entry.provider) : false;

  return (
    <Region title={t("automatedTest")} level={sectionLevel} headingId="control-automated-rule-heading">
      {catalog.status === "error" && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadTheAutomatedTest")}
          onRetry={() => void catalog.load()}
        />
      )}
      <Facts aria-label={t("automatedTestDetails")}>
        <MetadataListItem label={t("test")}>
          {entry ? (
            <TightStack>
              <Mark kind="connector" id={entry.provider}>
                <Link href={testHref(entry.ruleId)} color="primary">{entry.title}</Link>
              </Mark>
              <Text type="supporting" color="secondary">{versionLabel(rule)}</Text>
            </TightStack>
          ) : (
            <TightStack>
              <Identifier value={rule} label={t("ruleVersion")} />
              {catalog.data && <Text color="secondary">{t("thisReleaseDoesNotDescribeThisTest")}</Text>}
            </TightStack>
          )}
        </MetadataListItem>
        <MetadataListItem label={t("source")}>
          <Text as="span" color={entry ? undefined : "secondary"}>
            {loading ? t("loading") : entry ? providerDisplay[entry.provider].label : translate("notAvailable")}
          </Text>
        </MetadataListItem>
        <MetadataListItem label={t("connection")}>
          {loading ? <Text as="span" color="secondary">{t("loading")}</Text>
            : entry ? (
              <TightStack>
                <ConnectorHealthText state={entry.connectorHealth} />
                {notConnected && provider && (
                  <Text type="supporting" color="secondary">
                    {provider.connectControlPrompt
                      ?? (hasLinkedChecks
                        ? t("pastChecksStayReadableNewChecksNeedA")
                        : t("connectThisSourceToRunAutomatedChecks"))}
                    {provider.setup.href !== null
                      ? canOpenSetup && (
                        <>{" "}<Link href={provider.setup.href} type="inherit" color="primary">{setupActionLabel(entry)}</Link></>
                      )
                      : (
                        <>{" "}<GuideTextLinks guide={setupGuide(entry.provider)} label={provider.setup.label} /></>
                      )}
                  </Text>
                )}
              </TightStack>
            ) : <Text as="span" color="secondary">{translate("notAvailable")}</Text>}
        </MetadataListItem>
      </Facts>
    </Region>
  );
}
