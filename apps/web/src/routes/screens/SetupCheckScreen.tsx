import { useTranslation } from "react-i18next";
import { SigningKeySection } from "../../handoff-package/SigningKeySection";
import { FeaturesSection } from "../../settings/FeaturesSection";
import { workspaceSectionId } from "../../settings/sections";
import ServerHealthSettingsSection from "../../settings/ServerHealthSettingsSection";
import { WorkspaceReads, WorkspaceReadsBanner } from "../../settings/workspaceReads";
import WorkspaceSettingsSection from "../../settings/WorkspaceSettingsSection";
import { Page } from "../../ui/layout";
import { OriginScope } from "../../ui/layout/OriginScope";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SetupCheckScreen() {
  const { t } = useTranslation("security-operations");
  const { access, sessionKey, search, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  if (verifyingNavigation) return <WorkspacePending view="setup-check" />;
  const section = workspaceSectionId(search);
  return (
    <WorkspaceReads key={section}>
      {section === "server-health" ? (
        <OriginScope origin={t("setup.origin")}>
          <ServerHealthSettingsSection access={access} />
        </OriginScope>
      ) : (
        <Page type="settings" notice={<WorkspaceReadsBanner />}>
          {section === "audits" ? (
            <SigningKeySection key={sessionKey} access={access} onAccessChange={onAccessChange} />
          ) : section === "features" ? (
            <FeaturesSection key={sessionKey} access={access} />
          ) : (
            <WorkspaceSettingsSection access={access} />
          )}
        </Page>
      )}
    </WorkspaceReads>
  );
}
