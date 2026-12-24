import { PeekBand } from "../ui/overlay/ResultCard";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { ContentStack } from "../ui/layout";
import { ConnectionTests } from "./ConnectionTests";
import { NO_AUTOMATED_TEST } from "./counting";
import { connectionStatus, settingsMissing, coverageHref } from "./display";
import type { CoverageConnector, CoverageTest } from "./transport";
import { useConnectorCoverage } from "./useConnectorCoverage";

type Tester = { connector: CoverageConnector; test: CoverageTest };

/**
 * The connected connectors whose tests map directly to one requirement of a shipped framework, one row each,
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
            <ConnectionTests
              key={identifier}
              items={connected}
              providerOf={({ connector }) => connector.provider}
              connectionOf={({ connector }) => connectionStatus(connector)}
              isSettingsMissing={({ connector }) => settingsMissing(connector)}
            >
              {({ test }) => <Text key={test.ruleId}>{testTitle(test.title)}</Text>}
            </ConnectionTests>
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
