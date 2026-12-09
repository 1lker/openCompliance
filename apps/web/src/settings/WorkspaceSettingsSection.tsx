import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { loadAuthentication, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { Facts } from "../ui/layout";
import { Region } from "../ui/Region";

const WORKSPACE_SECTION_DESCRIPTION =
  "Workspace name and sign-in policy are configured on the server that runs Open Compliance.";

/**
 * Read-only workspace identity and sign-in policy summary hosted above Setup check
 * on `/settings/workspace` (IAN-601, SPEC §6.3). Every state keeps a stable single-line
 * value height so the Setup check page never shifts layout as `/api/authentication` resolves.
 */
export function WorkspaceSettingsSection({ access }: { access: WorkspaceAccess }) {
  const { isExampleWorkspace } = useExampleIdentity(access);
  const authQuery = useQuery<boolean | null>({
    queryKey: ["authentication", ...sessionScopeKey(access)],
    queryFn: async ({ signal }) => {
      try {
        return await loadAuthentication(signal);
      } catch (error) {
        if (signal.aborted) throw error;
        return null;
      }
    },
    meta: { shellBackground: true },
    retry: false,
    staleTime: 60_000,
  });

  const workspaceLabel = isExampleWorkspace
    ? "Example workspace"
    : access.workspaceId === "demo"
      ? "Public demo"
      : access.workspaceId;

  const signInLabel = authQuery.isPending
    ? "Loading..."
    : authQuery.data === true
      ? "OpenID Connect (OIDC)"
      : authQuery.data === false
        ? "Access codes"
        : "Configured on server";

  return (
    <Region title="Workspace" description={WORKSPACE_SECTION_DESCRIPTION}>
      <Facts
        placement="page"
        items={[
          { label: "Workspace", value: <Text>{workspaceLabel}</Text> },
          { label: "Sign-in", value: <Text>{signInLabel}</Text> },
        ]}
      />
    </Region>
  );
}

export default WorkspaceSettingsSection;
