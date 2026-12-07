import type { WorkspaceAccess } from "../api";
import { usePageHeadingId } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";

/**
 * The not-set-up block for the GitHub connection page (DESIGN.md 4.5). Because the page title
 * already names "GitHub connection", the block starts with the plain `Not connected` status
 * instead of repeating the title, while preserving the group's accessible name via `labelledBy`.
 */
export default function GitHubNotSetUp({
  consequence,
  access,
  headingId,
}: {
  consequence: string;
  access: WorkspaceAccess | undefined;
  headingId?: string;
}) {
  const pageHeadingId = usePageHeadingId();
  return (
    <NotSetUp
      capability="GitHub connection"
      labelledBy={headingId ?? pageHeadingId}
      consequence={consequence}
      access={access}
    />
  );
}
