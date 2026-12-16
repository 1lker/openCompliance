import type { WorkspaceAccess } from "../api";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { usePageHeadingId } from "../ui/layout";

/**
 * The not-set-up block for the GitHub connection page (DESIGN.md 4.5). Because the page title
 * already names "GitHub", the block starts with the plain `Not connected` status
 * instead of repeating the title, while preserving the group's accessible name via `labelledBy`.
 */
export default function GitHubNotSetUp({
  consequence,
  access,
  headingId,
  exampleInHeader,
}: {
  consequence: string;
  access: WorkspaceAccess | undefined;
  headingId?: string;
  exampleInHeader?: boolean;
}) {
  const pageHeadingId = usePageHeadingId();
  return (
    <ConnectorNotSetUp
      provider="github"
      labelledBy={headingId ?? pageHeadingId}
      consequence={consequence}
      access={access}
      exampleInHeader={exampleInHeader}
    />
  );
}
