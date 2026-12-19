import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Heading } from "@astryxdesign/core/Heading";
import { useEffect, useState, type ReactNode } from "react";
import { changeSession } from "./api";
import { AccessEndedBanner } from "./access-ended/AccessEndedBanner";
import { useAccessEndedNotice } from "./access-ended/accessEnded";
import { returnedSessionEnded, withoutReturnedReason } from "./connector-return/connectorReturn";
import { EvidenceSignIn } from "./EvidenceAccess";
import ExampleRoleChooser from "./example-roles/ExampleRoleChooser";
import { useExampleRoster } from "./example-roles/useExampleRoster";
import FirstSetup from "./first-setup/FirstSetup";
import { loadSetupState, type FirstAdministrator, type SetupState } from "./first-setup/transport";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";
import { useDocumentTitle } from "./ui/documentTitle";
import { SignInFrame } from "./ui/layout";
import { RegionSkeleton } from "./ui/states/PageSkeleton";
import type { ProtectedView } from "./workspace-session/types";
import {
  signInReturnReason, takeCodeFromLocation, takeResetCodeFromLocation, takeSetupCodeFromLocation,
} from "./workspace-session/signInLink";
import { oidcReturnTo } from "./workspace-session/useSignInLanding";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "./shared/timeouts";

const SETUP_HEADING = "Set up Open Compliance";

/**
 * Whether the deployment still needs its first administrator. A failed read offers sign-in, unless
 * the page holds a setup link: then the setup form shows, and the server decides when it is sent.
 */
function useSetupState(withSetupLink: boolean): SetupState | "loading" {
  const [state, setState] = useState<SetupState | "loading">("loading");
  useEffect(() => {
    const controller = new AbortController();
    void loadSetupState(withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS)).then(
      (value) => { if (!controller.signal.aborted) setState(value); },
      () => { if (!controller.signal.aborted) setState({ needed: withSetupLink, hostInstall: false }); },
    );
    return () => controller.abort();
  }, [withSetupLink]);
  return state;
}

export default function WorkspaceSignIn({
  view,
  notFound = false,
  onSuccess,
  appearanceMenu,
}: {
  view: ProtectedView;
  notFound?: boolean;
  onSuccess: () => void;
  appearanceMenu: ReactNode;
}) {
  const { t } = useTranslation();
  const [setupCode] = useState(takeSetupCodeFromLocation);
  const setupState = useSetupState(setupCode !== undefined);
  const setupNeeded = setupState === "loading" ? "loading" : setupState.needed;
  const hostInstall = setupState !== "loading" && setupState.hostInstall;
  const [administrator, setAdministrator] = useState<FirstAdministrator | null>(null);
  const [signingIn, setSigningIn] = useState(false);
  const [linkCode] = useState(takeCodeFromLocation);
  const [resetCode] = useState(takeResetCodeFromLocation);
  // Someone who opened a sign-in link signs in; only the setup screen needs no code of its own.
  const settingUp = setupNeeded === true && !administrator && (setupCode !== undefined || linkCode === undefined);
  const heading = settingUp ? SETUP_HEADING : t(`headings.${notFound ? "overview" : view}`);
  useDocumentTitle(heading);
  const accessEnded = useAccessEndedNotice();
  const invitationCode = administrator?.invitationCode ?? linkCode;
  const [reason] = useState(() => signInReturnReason(window.location.search));
  const { search, locationHref, onNavigateSearch } = useWorkspaceRoute();
  const sessionEnded = notFound ? undefined : returnedSessionEnded(view, search);
  const requested = sessionEnded ? withoutReturnedReason(search, sessionEnded) : search;
  const unknownHref = notFound ? locationHref : undefined;
  const notice = sessionEnded ? {
    title: t("session.title", { name: sessionEnded.name }),
    description: t("session.description", { name: sessionEnded.name }),
  } : reason ? {
    title: t(`returns.${reason}.title`),
    description: t(`returns.${reason}.description`),
  } : undefined;
  const roster = useExampleRoster(false).state;
  const publicExample = roster.kind === "ready" && roster.roster.readOnly;
  const signedIn = () => {
    if (sessionEnded) onNavigateSearch(requested, { replace: true });
    onSuccess();
  };
  const created = (first: FirstAdministrator) => {
    setAdministrator(first);
    // With access codes the new administrator is signed in at once; should that fail, the sign-in
    // form below holds their code.
    if (first.signInMethod !== "accessCode") return;
    setSigningIn(true);
    void changeSession(first.invitationCode).then(signedIn, () => setSigningIn(false));
  };
  if (setupNeeded === "loading" || settingUp || signingIn) {
    return (
      <SignInFrame appearanceMenu={appearanceMenu}>
        <Heading level={1}>{heading}</Heading>
        {settingUp
          ? <FirstSetup setupCode={setupCode} hostInstall={hostInstall} onCreated={created} />
          : <RegionSkeleton label={t("signIn.loading")} rows={2} />}
      </SignInFrame>
    );
  }
  return (
    <SignInFrame appearanceMenu={appearanceMenu}>
      <Heading level={1}>{heading}</Heading>
      {accessEnded
        ? <AccessEndedBanner accessEnded={accessEnded.accessEnded} />
        : notice && <Banner status="warning" role="alert" {...notice} />}
      <ExampleRoleChooser requested={requested} unknownHref={unknownHref} />
      {/* The public example accepts no sign-in link or code: its roles are the way in. */}
      {!publicExample && (
        <EvidenceSignIn onSuccess={signedIn} showHeading={false} returnTo={oidcReturnTo(requested, unknownHref)}
          invitationCode={invitationCode} resetCode={resetCode} />
      )}
    </SignInFrame>
  );
}
