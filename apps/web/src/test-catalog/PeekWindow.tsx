import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import GitHubWindow from "../GitHubWindow";
import { readRepositories } from "../github-connection/repositories";
import { selectedRepositories } from "../github-connection/RepositorySelect";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { sessionScopeKey } from "../shared/access";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";

/** Change approval needs dates and, for multi-repository installations, an explicit selection. */
export default function PeekWindow({ access, title, onClose, onReload }: {
  access: WorkspaceAccess;
  title: string;
  onClose: () => void;
  onReload?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { onAccessChange } = useWorkspaceRoute();
  const [lifetime] = useState(() => new AbortController());
  const repositories = useQuery({
    queryKey: ["github-window-repositories", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => readRepositories(access, withRequestTimeout(signal)),
  });
  return (
    <InfoDialog title={title} onClose={() => { lifetime.abort(); onClose(); }}>
      {repositories.isPending ? <RegionSkeleton label={t("providers.github.loadingRepositories")} />
        : repositories.isError ? (
          <PageFailure kind="load" title={t("providers.github.couldNotLoadRepositories")} onRetry={() => void repositories.refetch()} />
        ) : (
          <GitHubWindow
            workspaceId={access.workspaceId}
            memberId={access.memberId}
            signal={lifetime.signal}
            repositories={selectedRepositories({ kind: "ready", report: repositories.data })}
            onAccessFailure={(error) => {
              if (!isAuthError(error)) return false;
              onAccessChange(error);
              return true;
            }}
            onHealthChanged={onReload}
          />
        )}
    </InfoDialog>
  );
}
