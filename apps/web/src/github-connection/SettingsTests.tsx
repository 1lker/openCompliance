import { ConnectorTestList, rowReason } from "../connectors/ConnectorResults";
import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { connectorSetupGuide } from "../connector-coverage/display";
import { GuideTextLinks } from "../ui/GuideLinks";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { useIsNarrow } from "../ui/breakpoints";
import { Actions, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import {
  installationUrl,
  permissionName,
  type SettingsReport,
} from "./testResults";
import type { RepositoryTestRow, TestedRepository } from "./testRows";

/** The setup guide section describing how to update a self-hosted GitHub App's permissions and accept the request. */
export const GITHUB_PERMISSIONS_GUIDE = connectorSetupGuide("install-the-app-and-set-the-connection");

/** The search parameter that holds the repository whose tests are open in the side panel. */
const OPEN_TESTS_PARAM = "tests";

/** The screen's search with the side panel open on one repository, or closed. */
export function withOpenTests(search: string, targetId: string | undefined): string {
  const params = new URLSearchParams(search);
  if (targetId) params.set(OPEN_TESTS_PARAM, targetId);
  else params.delete(OPEN_TESTS_PARAM);
  return `?${params.toString()}`;
}

/** A selected repository with its settings tests; without rows while the results that count are not known. */
export type RepositoryResults = TestedRepository & { rows: readonly RepositoryTestRow[] | undefined };

/** The permissions the installation has not accepted yet, each with the tests that wait for it and the step to take. */
export function PermissionsBanner({ report }: { report: SettingsReport }) {
  const { t } = useTranslation("evidence-connectors");
  // On a narrow screen the action goes under the text at full width, so the text keeps the banner's width.
  const isNarrow = useIsNarrow();
  const action = (
    <Button
      label={t("providers.github.openGitHub")}
      variant="secondary"
      href={installationUrl(report)}
    />
  );
  return (
    <Banner
      status="warning"
      title={t("providers.github.updateAndAcceptTheNewPermissionsInGitHub")}
      description={
        <TightStack>
          {report.missingPermissions.map((item) => (
            <Text key={item.permission} as="p">
              {connectorText("providers.github.permissionsNeeded", { permission: permissionName(item.permission), tests: item.tests.join(", ") })}
            </Text>
          ))}
          <Text as="p">
            {t("providers.github.value1ForASelfHostedGitHubAppUpdate")}
          </Text>
          <Text as="p">
            {t("providers.github.value2ThenHaveAnOrganizationOwnerOpenThe")}{" "}
            <GuideTextLinks guide={GITHUB_PERMISSIONS_GUIDE} label={t("providers.github.setupGuide")} />
          </Text>
          {isNarrow && <Actions stretchBelow="narrow">{action}</Actions>}
        </TightStack>
      }
      endContent={isNarrow ? undefined : action}
    />
  );
}

/** The side panel for one repository's settings tests, mounted in the page's `overlays` slot. */
export function SettingsTestsDrawer({ repositories }: { repositories: readonly RepositoryResults[] }) {
  const { t } = useTranslation("evidence-connectors");
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const open = new URLSearchParams(search).get(OPEN_TESTS_PARAM) ?? undefined;
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const target = repositories.find((item) => item.targetId === open);
  if (!target?.rows) return null;
  return (
    <InfoDrawer title={target.name} subtitle={t("providers.github.repositorySettingsTests")} isOpen onClose={() => setOpen(undefined)}>
      <PeekBlock title={t("providers.common.tests")}>
        <ConnectorTestList label={t("providers.github.repositorySettingsTests")} rows={target.rows} reasonOf={rowReason} withTime />
      </PeekBlock>
    </InfoDrawer>
  );
}
