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
import AiDraftingSettings from "./AiDraftingSettings";
import RolesSection from "./RolesSection";
import WorkspaceNameDialog from "./WorkspaceNameDialog";
import { useWorkspaceRead } from "./workspaceReads";

/**
 * An administrator names the workspace here. The server sets the sign-in method.
 * The loading skeleton matches the row height while authentication resolves.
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
      <AiDraftingSettings access={access} />
      {access.workspaceId !== "demo" && meets(access, "workspace_administration:workspace") && (
        <MessageTemplateRegister access={access} />
      )}
      {nameDialog}
      {access.capabilities && meets(access, "workspace_administration:workspace") && <RolesSection access={access} />}
    </>
  );
}

export default WorkspaceSettingsSection;
