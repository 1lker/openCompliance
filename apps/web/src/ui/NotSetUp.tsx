import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import type { WorkspaceAccess } from "../api";
import { views } from "../workspace-nav";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ConnectorHealthText } from "./status/ConnectorHealthText";

/** Who can set a capability up, and where an operator sees what is missing. */
const OPERATOR_ADVICE = "The administrator of the server that runs Open Compliance sets this up. Setup check lists what is missing.";
const MEMBER_ADVICE = "Ask an operator of this workspace to have the server administrator set it up.";

/**
 * The one state for a capability the server is not set up for: the capability's name with the plain
 * `Not connected` status, what the person cannot do yet, and who can change that. An operator also gets
 * a link to Setup check; everyone else is told whom to ask. It has no tone and no retry, because nothing
 * is wrong and trying again changes nothing. Show it before the person starts the work, in place of the
 * action it makes impossible.
 */
export function NotSetUp({ capability, consequence, access, headingLevel }: {
  /** The capability as a person names it: `Document storage`, `Follow-up drafting`. */
  capability: string;
  /** One sentence on what cannot be done yet, and what to do meanwhile where there is something. */
  consequence: string;
  /** The viewer, who decides whether Setup check is offered. */
  access: WorkspaceAccess | undefined;
  /** Gives the capability a heading at this level; without it the name is plain text in a labelled group. */
  headingLevel?: 2 | 3 | 4;
}) {
  const nameId = useId();
  const canOpenSetupCheck = access !== undefined && !isRoleRestricted(access, "setup-check");
  return (
    <VStack gap={2} role="group" aria-labelledby={nameId}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        {headingLevel
          ? <Heading level={headingLevel} id={nameId}>{capability}</Heading>
          : <Text weight="semibold" id={nameId}>{capability}</Text>}
        <ConnectorHealthText state="not_configured" />
      </HStack>
      <Text color="secondary">{consequence}</Text>
      <Text color="secondary">{canOpenSetupCheck ? OPERATOR_ADVICE : MEMBER_ADVICE}</Text>
      {canOpenSetupCheck && <HStack><Link href={views["setup-check"].href} hasUnderline>Open Setup check</Link></HStack>}
    </VStack>
  );
}
