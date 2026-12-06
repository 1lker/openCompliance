import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { views } from "../workspace-nav";
import { isRoleRestricted } from "../workspace-session/selectors";

const OPERATOR_ADVICE =
  "The administrator of the server that runs Open Compliance sets this up. Setup check lists what is missing.";
const MEMBER_ADVICE =
  "Ask an operator of this workspace to have the server administrator set it up.";

/**
 * The not-set-up block for the GitHub connection page (DESIGN.md 4.5). Because the page title
 * already names "GitHub connection", the block starts with the plain `Not connected` status
 * instead of repeating the title, while preserving the group's accessible name.
 * Built locally because shared `ui/NotSetUp` does not yet support omitting its title (IAN-365).
 */
export default function GitHubNotSetUp({
  consequence,
  access,
}: {
  consequence: string;
  access: WorkspaceAccess | undefined;
}) {
  const canOpenSetupCheck = access !== undefined && !isRoleRestricted(access, "setup-check");
  return (
    <VStack gap={2} role="group" aria-label="GitHub connection">
      <HStack gap={2} vAlign="center" wrap="wrap">
        <ConnectorHealthText state="not_configured" />
      </HStack>
      <Text color="secondary">{consequence}</Text>
      <Text color="secondary">{canOpenSetupCheck ? OPERATOR_ADVICE : MEMBER_ADVICE}</Text>
      {canOpenSetupCheck && (
        <HStack>
          <Link href={views["setup-check"].href} hasUnderline>Open Setup check</Link>
        </HStack>
      )}
    </VStack>
  );
}
