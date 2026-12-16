import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useId } from "react";
import type { WorkspaceAccess } from "../api";
import { viewForPath } from "../routes/paths";
import { serverHealthHref } from "../settings/links";
import { isRoleRestricted } from "../workspace-session/selectors";
import { useResolvedPageHeadingId } from "./PageHeader";
import { ConnectorHealthText } from "./status/ConnectorHealthText";

/** Who can set a capability up, and where an operator sees what is missing. */
const OPERATOR_ADVICE = "Your server administrator sets this up. Server health lists what is missing.";
const OPERATOR_ON_SETUP_CHECK_ADVICE = "Your server administrator sets this up.";
const MEMBER_ADVICE = "Ask an operator of this workspace to have the server administrator set it up.";
const DEMO_ADVICE = "Your server administrator sets this up in a private workspace.";

/** The line under a settings group whose values the viewer cannot edit because the server sets them. */
export const SET_BY_SERVER_NOTE = "Set by your server administrator.";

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
   */
  headingLevel?: 2 | 3;
  /**
   * True (default) when Setup check actively probes this capability (`apps/api/src/deployment_check/live.rs`).
   * Set `false` for capabilities Setup check does NOT probe (Slack, Scheduled collection,
   * Audit handoff signing, Email/webhook notifications, Follow-up drafting): suppresses the
   * `Open Workspace settings` link and uses plain server-administrator advice instead of
   * `"Server health lists what is missing."`.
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
  | { setupGuideHref?: undefined; guideAdvice?: undefined }
  | {
    /**
     * The capability's own section of the setup guide (a connector). An operator is sent there, the one
     * place that says what to set up, in place of Setup check, which lists a connector the server is not
     * set up for without saying how.
     */
    setupGuideHref: string;
    /** What an operator is told beside the setup guide, in place of the Setup check sentence. */
    guideAdvice: string;
  }
) & (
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
 * person cannot do yet, and who can change that. For a connector (`setupGuideHref`) an operator gets its
 * section of the setup guide, where its connect steps are. Otherwise an operator gets a link to Setup check when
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
  setupGuideHref,
  guideAdvice,
}: NotSetUpProps) {
  const nameId = useId();
  const externalHeadingId = useResolvedPageHeadingId(labelledBy);
  const isDemoWorkspace = access?.workspaceId === "demo";
  const canOpenSetupCheck = access !== undefined && !isRoleRestricted(access, "setup-check");
  const onSetupCheck = isOnSetupCheck();
  const offerGuide = setupGuideHref !== undefined && canOpenSetupCheck && !isDemoWorkspace;
  const offerSetupCheck = !offerGuide && inSetupCheck && canOpenSetupCheck && !onSetupCheck && operatorAdvice === undefined;
  const advice = isDemoWorkspace
    ? DEMO_ADVICE
    : !canOpenSetupCheck
      ? MEMBER_ADVICE
      : offerGuide
        ? guideAdvice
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
  // One panel (`states.css`): a quiet plug tile, the name and its `Not connected` status, what cannot be done and who
  // sets it up as one block of text, and the one way forward as a link with no underline at rest.
  return (
    <div className="oc-not-set-up" role="group" aria-labelledby={externalHeadingId ?? nameId}>
      <span className="oc-not-set-up-tile" aria-hidden="true"><Icon icon="oc:notConnected" size="sm" /></span>
      <div className="oc-not-set-up-body">
        <div className="oc-not-set-up-head">
          {renderedTitle}
          <ConnectorHealthText state="not_configured" />
        </div>
        <Text color="primary">{consequence}</Text>
        <Text color="secondary">{advice}</Text>
        {offerGuide && (
          <span className="oc-not-set-up-link">
            <Link href={setupGuideHref} isExternalLink weight="medium">Open setup guide</Link>
          </span>
        )}
        {offerSetupCheck && (
          <span className="oc-not-set-up-link">
            <Link href={serverHealthHref} weight="medium">Open Workspace settings <Icon icon="oc:goTo" size="sm" /></Link>
          </span>
        )}
      </div>
    </div>
  );
}
