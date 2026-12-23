import { PeekBand } from "../ui/overlay/ResultCard";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { ContentStack, DividerRows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { NO_AUTOMATED_TEST } from "./counting";
import { connectionStatus, settingsMissing, coverageHref } from "./display";
import type { CoverageConnector, CoverageTest } from "./transport";
import { useConnectorCoverage } from "./useConnectorCoverage";

type Tester = { connector: CoverageConnector; test: CoverageTest };

/**
 * The connected connectors whose tests map directly to one requirement of a shipped framework,
 * with unconnected connectors collapsed into one summary line so the detail pane stays scannable.
 */
export default function RequirementConnectors({ access, framework, edition, identifier, onAccessChange }: {
  access: WorkspaceAccess;
  framework: string;
  edition: string;
  identifier: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  // Only a session that ended or lost its role is the workspace's business; a coverage that cannot be
  // read leaves the requirement without this section.
  const accessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const { coverage } = useConnectorCoverage(access, accessFailure);
  if (!coverage) return null;
  const testers: Tester[] = coverage.connectors.flatMap((connector) => connector.tests
    .filter((test) => test.requirements.some((requirement) => requirement.framework === framework
      && requirement.edition === edition && requirement.identifier === identifier))
    .map((test) => ({ connector, test })));
  const connected = testers.filter(({ connector }) => connector.state !== "not_set_up");
  const unconnected = testers.filter(({ connector }) => connector.state === "not_set_up");
  const unconnectedProviders = new Set(unconnected.map(({ connector }) => connector.provider));
  const singleUnconnected = unconnected.length === 1 ? unconnected[0] : undefined;
  const coverageLinkHref = singleUnconnected
    ? coverageHref(singleUnconnected.connector.provider)
    : workspaceHref("connector-coverage");

  return (
    <PeekBand title={t("automatedTests")} headingId="framework-tested-by-heading">
      {testers.length === 0 ? (
        <Text color="secondary">{NO_AUTOMATED_TEST}{t("soItStaysManualEvidence")}</Text>
      ) : (
        <ContentStack>
          {connected.length > 0 && (
            <DividerRows kind="log">
              {connected.map(({ connector, test }) => {
                const { health, detail } = connectionStatus(connector);
                return (
                  <TightStack key={test.ruleId}>
                    <Mark kind="connector" id={connector.provider}>
                      <Text>
                        <Link href={coverageHref(connector.provider)} color="inherit">{providerDisplay[connector.provider].label}</Link>
                      </Text>
                    </Mark>
                    <Text type="supporting" color="secondary">{testTitle(test.title)}</Text>
                    <ConnectorHealthText state={health} reason={detail} settingsMissing={settingsMissing(connector)} size="supporting" />
                  </TightStack>
                );
              })}
            </DividerRows>
          )}
          {unconnected.length > 0 && (
            <Text color="secondary">
              {unconnected.length} {unconnected.length === 1 ? "test" : "tests"} {t("availableFrom")}{" "}
              {unconnectedProviders.size} {t("unconnected")} {unconnectedProviders.size === 1 ? "connector" : "connectors"}
              {" — "}
              <Link href={coverageLinkHref} color="inherit" type="inherit">
                {t("viewInConnectorCoverage")}
              </Link>
            </Text>
          )}
        </ContentStack>
      )}
    </PeekBand>
  );
}
