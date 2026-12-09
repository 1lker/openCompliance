import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import type { WorkspaceAccess } from "../api";
import { viewForPath } from "../routes/paths";
import { views } from "../workspace-nav";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ConnectorHealthText } from "./status/ConnectorHealthText";

/** Who can set a capability up, and where an operator sees what is missing. */
const OPERATOR_ADVICE = "The administrator of the server that runs Open Compliance sets this up. Setup check lists what is missing.";
const OPERATOR_ON_SETUP_CHECK_ADVICE = "The administrator of the server that runs Open Compliance sets this up.";
const MEMBER_ADVICE = "Ask an operator of this workspace to have the server administrator set it up.";
const DEMO_ADVICE = "The administrator of the server that runs Open Compliance sets this up in a private workspace.";

function isOnSetupCheck(): boolean {
  if (typeof window === "undefined") return false;
  if (viewForPath(window.location.pathname) === "setup-check") return true;
  return new URLSearchParams(window.location.search).get("view") === "setup-check";
}

export type NotSetUpProps = {
  /** One sentence on what cannot be done yet, and what to do meanwhile where there is something. */
  consequence: string;
  /** The viewer, who decides whether Setup check is offered. */
  access: WorkspaceAccess | undefined;
  /**
   * Gives the capability a heading at level 2 or 3; omitted renders `<Text type="label">`.
   * Ignored when `labelledBy` is set.
   * `@deprecated` value `4` is kept strictly for compile-time compatibility with parallel job W17-C
   * (`FollowUpDraft.tsx:177`) and renders `<Text type="label">` at runtime (never `<h4>`).
   */
  headingLevel?: 2 | 3 | 4;
  /**
   * True (default) when Setup check actively probes this capability (`apps/api/src/deployment_check/live.rs`).
   * Set `false` for capabilities Setup check does NOT probe (Slack, Scheduled collection,
   * Audit handoff signing, Email/webhook notifications, Follow-up drafting): suppresses the
   * `Open Setup check` link and uses plain server-administrator advice instead of
   * `"Setup check lists what is missing."`.
   */
  inSetupCheck?: boolean;
  /**
   * Plain product guidance shown to an operator when Setup check is not offered (either already on
   * Setup check or `inSetupCheck === false`).
   */
  onSetupCheckAdvice?: string;
  /**
   * Shown to an operator instead of the Setup check sentence and link when this capability is not
   * listed on Setup check, naming where the server administrator sets it up.
   */
  operatorAdvice?: string;
} & (
  | {
    /** The capability as a person names it: `Document storage`, `Follow-up drafting`. */
    capability: string;
    /** The id of an existing page heading that already names this capability; suppresses rendering a repeated heading. */
    labelledBy?: string;
  }
  | {
    capability?: string;
    labelledBy: string;
  }
);

/**
 * The one state for a capability the server is not set up for: the capability's name with the plain
 * `Not connected` status (or the status alone when `labelledBy` names the page heading), what the
 * person cannot do yet, and who can change that. An operator also gets a link to Setup check when
 * Setup check probes the capability (`inSetupCheck`, default `true`) and they are not already on
 * Setup check (otherwise `onSetupCheckAdvice` can give plain guidance instead); in the example
 * workspace everyone is told a private workspace's server administrator sets it up; everyone else is
 * told whom to ask. It has no tone and no retry, because nothing is wrong and trying again changes
 * nothing. Show it before the person starts the work, in place of the action it makes impossible.
 */
export function NotSetUp({
  capability,
  consequence,
  access,
  headingLevel,
  inSetupCheck = true,
  labelledBy,
  onSetupCheckAdvice,
  operatorAdvice,
}: NotSetUpProps) {
  const nameId = useId();
  const externalHeadingId = labelledBy || undefined;
  const isDemoWorkspace = access?.workspaceId === "demo";
  const canOpenSetupCheck = access !== undefined && !isRoleRestricted(access, "setup-check");
  const onSetupCheck = isOnSetupCheck();
  const offerSetupCheck = inSetupCheck && canOpenSetupCheck && !onSetupCheck && operatorAdvice === undefined;
  const advice = isDemoWorkspace
    ? DEMO_ADVICE
    : !canOpenSetupCheck
      ? MEMBER_ADVICE
      : operatorAdvice !== undefined
        ? operatorAdvice
        : !inSetupCheck || onSetupCheck
          ? (onSetupCheckAdvice ?? OPERATOR_ON_SETUP_CHECK_ADVICE)
          : OPERATOR_ADVICE;
  const renderedTitle = !externalHeadingId ? (
    headingLevel === 2 || headingLevel === 3
      ? <Heading level={headingLevel} id={nameId}>{capability}</Heading>
      : <Text type="label" id={nameId}>{capability}</Text>
  ) : null;
  return (
    <VStack gap={2} role="group" aria-labelledby={externalHeadingId ?? nameId}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        {renderedTitle}
        <ConnectorHealthText state="not_configured" />
      </HStack>
      <Text color="secondary">{consequence}</Text>
      <Text color="secondary">{advice}</Text>
      {offerSetupCheck && <HStack><Link href={views["setup-check"].href} hasUnderline>Open Setup check</Link></HStack>}
    </VStack>
  );
}
