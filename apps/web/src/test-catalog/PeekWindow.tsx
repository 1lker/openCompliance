import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import GitHubWindow from "../GitHubWindow";
import { selectedRepositories } from "../github-connection/RepositorySelect";
import { useRepositories } from "../github-connection/useRepositories";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { isAuthError } from "../shared/apiError";
import { PageFailure } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";

/** Use the connector's own repository selection and window form, including the single-repository fallback. */
export default function PeekWindow({ access, title, onClose, onReload }: {
  access: WorkspaceAccess;
  title: string;
  onClose: () => void;
  onReload?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { onAccessChange } = useWorkspaceRoute();
  const [lifetime] = useState(() => new AbortController());
  function accessFailure(error: unknown) {
    if (!isAuthError(error)) return false;
    onAccessChange(error);
    return true;
  }
  const repositories = useRepositories(access, lifetime.signal, accessFailure);
  return (
    <InfoDialog title={title} onClose={() => { lifetime.abort(); onClose(); }}>
      {repositories.state.kind === "loading" ? (
        <RegionSkeleton label={t("providers.github.loadingRepositories")} />
      ) : repositories.state.kind === "error" ? (
        <PageFailure kind="load" title={t("providers.github.couldNotLoadRepositories")} onRetry={repositories.reload} />
      ) : (
        <GitHubWindow
          workspaceId={access.workspaceId}
          memberId={access.memberId}
          signal={lifetime.signal}
          repositories={selectedRepositories(repositories.state)}
          onAccessFailure={accessFailure}
          onHealthChanged={onReload}
          isDialog
        />
      )}
    </InfoDialog>
  );
}
