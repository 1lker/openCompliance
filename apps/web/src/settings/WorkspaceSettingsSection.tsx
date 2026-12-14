import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import { loadAuthentication, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { InlineRow, PageFailure, Region, SettingRow, SettingRows } from "../ui/layout";
import { SET_BY_SERVER_NOTE } from "../ui/NotSetUp";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import { UNNAMED_WORKSPACE_LABEL, useSessionNames } from "../workspace-session/sessionNames";
import WorkspaceNameDialog from "./WorkspaceNameDialog";
import { useWorkspaceRead } from "./workspaceReads";

/**
 * Workspace identity and sign-in policy summary hosted above Setup check on `/settings/workspace` (IAN-601,
 * IAN-731). An administrator names the workspace here; the sign-in method is set by the server. The loading
 * skeleton matches single-line body height so the page never shifts layout as `/api/authentication` resolves.
 */
export function WorkspaceSettingsSection({ access }: { access: WorkspaceAccess }) {
  const { isExampleWorkspace } = useExampleIdentity(access);
  const { workspaceName } = useSessionNames(access);
  const [renaming, setRenaming] = useState(false);
  const authQuery = useQuery<boolean>({
    queryKey: ["authentication", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => loadAuthentication(signal),
    meta: { shellBackground: true },
    retry: false,
    staleTime: 60_000,
  });
  const { refetch } = authQuery;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);
  const coordinated = useWorkspaceRead("auth", {
    failed: authQuery.isError,
    hasResult: authQuery.data !== undefined,
    isRetrying: authQuery.isFetching,
    retry,
  });

  const workspaceLabel = workspaceName
    ?? (isExampleWorkspace ? "Example workspace" : access.workspaceId === "demo" ? "Public demo" : UNNAMED_WORKSPACE_LABEL);
  const canRename = reachesSection(access, "renameWorkspace");
  const nameRow = (
    <SettingRow
      label="Name"
      value={
        <InlineRow justify="end">
          <Text>{workspaceLabel}</Text>
          {canRename && (
            <Button
              label={workspaceName ? "Change name" : "Name workspace"}
              variant="secondary"
              onClick={() => setRenaming(true)}
            />
          )}
        </InlineRow>
      }
    />
  );
  const nameDialog = canRename && (
    <WorkspaceNameDialog access={access} name={workspaceName ?? ""} isOpen={renaming} onClose={() => setRenaming(false)} />
  );

  const signInValue = authQuery.isPending ? (
    <InlineTextSkeleton label="Loading sign-in method" />
  ) : authQuery.isError ? (
    <Text color="secondary">Not available</Text>
  ) : (
    <Text>
      {authQuery.data
        ? "Single sign-on (OpenID Connect)"
        : isExampleWorkspace
          ? "Example roster (preview)"
          : "Access codes"}
    </Text>
  );

  return (
    <>
      <Region title="Workspace identity">
        <SettingRows aria-label="Workspace identity">
          {nameRow}
          <SettingRow label="Sign-in method" description={SET_BY_SERVER_NOTE} value={signInValue} />
        </SettingRows>
        {authQuery.isError && !coordinated && (
          <PageFailure
            kind="load"
            headingLevel={3}
            title="Could not load sign-in method"
            description="Try again to check how this workspace signs members in."
            isRetrying={authQuery.isFetching}
            onRetry={retry}
          />
        )}
      </Region>
      {nameDialog}
    </>
  );
}

export default WorkspaceSettingsSection;
