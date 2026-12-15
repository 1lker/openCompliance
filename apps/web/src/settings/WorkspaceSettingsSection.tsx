import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { authenticationQueryOptions } from "../data/authenticationQuery";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ContentStack, InlineRow, SettingRow, SettingRows } from "../ui/layout";
import { SET_BY_SERVER_NOTE } from "../ui/NotSetUp";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { MessageTemplateRegister } from "./MessageTemplateRegister";
import { meets, reachesSection } from "../workspace-session/capabilities";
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
  const authQuery = useQuery(authenticationQueryOptions(access));
  const { refetch } = authQuery;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);
  // A failed read is the Workspace page's one banner; the row says only that the method is not available.
  useWorkspaceRead("auth", {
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
      {/* The page title already says Workspace, so these rows sit under it without a second heading. */}
      <ContentStack as="section" aria-label="Workspace identity">
        <SettingRows aria-label="Workspace identity">
          {nameRow}
          <SettingRow label="Sign-in method" description={SET_BY_SERVER_NOTE} value={signInValue} />
        </SettingRows>
      </ContentStack>
      {access.workspaceId !== "demo" && meets(access, "workspace_administration:workspace") && (
        <MessageTemplateRegister access={access} />
      )}
      {nameDialog}
    </>
  );
}

export default WorkspaceSettingsSection;
