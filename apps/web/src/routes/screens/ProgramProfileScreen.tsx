import { useTranslation } from "react-i18next";
import ProgramProfileView from "../../program-profile/ProgramProfileView";
import { PageHostProvider } from "../../ui/layout/PageHostContext";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { workspaceHref } from "../paths";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProgramProfileScreen() {
  const { t } = useTranslation("shell-home");
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  const title = t("nav.companyProfile");
  return (
    <PageHostProvider title={title} areaBreadcrumbs={[
      { label: t("nav.settings"), href: workspaceHref("settings") },
      { label: title, href: workspaceHref("program-profile") },
    ]}>
      {verifyingNavigation
        ? <WorkspacePending view="program-profile" />
        : <ProgramProfileView key={sessionKey} access={access} onAccessChange={onAccessChange} />}
    </PageHostProvider>
  );
}
