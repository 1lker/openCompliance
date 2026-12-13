import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback } from "react";
import { loadAuthentication, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { PageFailure, Region, SettingRow, SettingRows } from "../ui/layout";
import { SET_BY_SERVER_NOTE } from "../ui/NotSetUp";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { useWorkspaceRead } from "./workspaceReads";

/**
 * Read-only workspace identity and sign-in policy summary hosted above Setup check
 * on `/settings/workspace` (IAN-601, IAN-731). The loading skeleton matches single-line body height
 * so the page never shifts layout as `/api/authentication` resolves.
 */
export function WorkspaceSettingsSection({ access }: { access: WorkspaceAccess }) {
  const { isExampleWorkspace } = useExampleIdentity(access);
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

  const workspaceLabel = isExampleWorkspace
    ? "Example workspace"
    : access.workspaceId === "demo"
      ? "Public demo"
      : access.workspaceId;

  if (authQuery.isError && !coordinated) {
    return (
      <Region title="Workspace identity" description={SET_BY_SERVER_NOTE}>
        <SettingRows aria-label="Workspace identity">
          <SettingRow label="Name" value={<Text>{workspaceLabel}</Text>} />
        </SettingRows>
        <PageFailure
          kind="load"
          headingLevel={3}
          title="Could not load sign-in method"
          description="Try again to check how this workspace signs members in."
          isRetrying={authQuery.isFetching}
          onRetry={retry}
        />
      </Region>
    );
  }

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
    <Region title="Workspace identity" description={SET_BY_SERVER_NOTE}>
      <SettingRows aria-label="Workspace identity">
        <SettingRow label="Name" value={<Text>{workspaceLabel}</Text>} />
        <SettingRow label="Sign-in method" value={signInValue} />
      </SettingRows>
    </Region>
  );
}

export default WorkspaceSettingsSection;
