import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { loadAuthentication, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { Facts, PageFailure, Region } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";

const WORKSPACE_SECTION_DESCRIPTION =
  "Workspace name and sign-in policy are configured on the server that runs Open Compliance.";

/**
 * Read-only workspace identity and sign-in policy summary hosted above Setup check
 * on `/settings/workspace` (IAN-601). The loading skeleton matches single-line body height
 * so the Setup check page never shifts layout as `/api/authentication` resolves.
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

  const workspaceLabel = isExampleWorkspace
    ? "Example workspace"
    : access.workspaceId === "demo"
      ? "Public demo"
      : access.workspaceId;

  if (authQuery.isError) {
    return (
      <Region title="Workspace identity" description={WORKSPACE_SECTION_DESCRIPTION}>
        <Facts
          placement="page"
          items={[{ label: "Name", value: <Text>{workspaceLabel}</Text> }]}
        />
        <PageFailure
          kind="load"
          headingLevel={3}
          title="Could not load sign-in method"
          description="Try again to check how this workspace signs members in."
          isRetrying={authQuery.isFetching}
          onRetry={() => void authQuery.refetch()}
        />
      </Region>
    );
  }

  const signInValue = authQuery.isPending ? (
    <InlineTextSkeleton label="Loading sign-in method" />
  ) : (
    <Text>{authQuery.data ? "OpenID Connect (OIDC)" : "Access codes"}</Text>
  );

  return (
    <Region title="Workspace identity" description={WORKSPACE_SECTION_DESCRIPTION}>
      <Facts
        placement="page"
        items={[
          { label: "Name", value: <Text>{workspaceLabel}</Text> },
          { label: "Sign-in method", value: signInValue },
        ]}
      />
    </Region>
  );
}

export default WorkspaceSettingsSection;
