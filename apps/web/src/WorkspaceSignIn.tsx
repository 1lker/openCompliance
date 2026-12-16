import { Banner } from "@astryxdesign/core/Banner";
import { Heading } from "@astryxdesign/core/Heading";
import { useEffect, useState, type ReactNode } from "react";
import { changeSession } from "./api";
import { AccessEndedBanner } from "./access-ended/AccessEndedBanner";
import { useAccessEndedNotice } from "./access-ended/accessEnded";
import { returnedSessionEnded, sessionEndedNotice, withoutReturnedReason } from "./connector-return/connectorReturn";
import { EvidenceSignIn } from "./EvidenceAccess";
import ExampleRoleChooser from "./example-roles/ExampleRoleChooser";
import { useExampleRoster } from "./example-roles/useExampleRoster";
import FirstSetup from "./first-setup/FirstSetup";
import { loadSetupNeeded, type FirstAdministrator } from "./first-setup/transport";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";
import { useDocumentTitle } from "./ui/documentTitle";
import { SignInFrame } from "./ui/layout";
import { RegionSkeleton } from "./ui/states/PageSkeleton";
import type { ProtectedView } from "./workspace-session/types";
import { signInReturnNotice, takeCodeFromLocation, takeSetupCodeFromLocation } from "./workspace-session/signInLink";
import { oidcReturnTo } from "./workspace-session/useSignInLanding";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "./shared/timeouts";

const signInHeadings: Record<ProtectedView, string> = {
  overview: "Sign in to Open Compliance",
  evidence: "Sign in to view evidence",
  "evidence-retention": "Sign in to manage evidence retention",
  engagements: "Sign in to view audit engagements",
  findings: "Sign in to view external findings",
  "internal-audits": "Sign in to view internal audits",
  "access-reviews": "Sign in to view access reviews",
  questionnaires: "Sign in to view security questionnaires",
  controls: "Sign in to view controls",
  "program-scope": "Sign in to view program scope",
  responsibilities: "Sign in to view program responsibilities",
  "program-profile": "Sign in to set up your company profile",
  "risk-register": "Sign in to view risks",
  people: "Sign in to view people",
  incidents: "Sign in to view incidents",
  vendors: "Sign in to view vendors",
  changes: "Sign in to view changes",
  "applicability-statements": "Sign in to view the Statement of Applicability",
  policies: "Sign in to view policies",
  "assigned-policies": "Sign in to view assigned policies",
  members: "Sign in to manage members",
  "scim": "Sign in to manage SCIM provisioning",
  "api-tokens": "Sign in to manage API tokens",
  "ai-assistants": "Sign in to connect an AI assistant",
  "my-work": "Sign in to view my work",
  inbox: "Sign in to view your inbox",
  activity: "Sign in to view the activity log",
  frameworks: "Sign in to view frameworks",
  "iso27001-isms": "Sign in to view ISO 27001 ISMS",
  "hipaa-risk-assessment": "Sign in to view HIPAA risk assessments",
  tests: "Sign in to view tests",
  "prowler-scans": "Sign in to view Prowler scans",
  "google-workspace": "Sign in to view Google Workspace",
  "google-cloud": "Sign in to view Google Cloud",
  slack: "Sign in to view Slack",
  "email-domains": "Sign in to view email domains",
  azure: "Sign in to view the Azure connection",
  aws: "Sign in to view the AWS account",
  entra: "Sign in to view Microsoft Entra ID",
  okta: "Sign in to view the Okta connection",
  rippling: "Sign in to view the Rippling connection",
  jumpcloud: "Sign in to view the JumpCloud connection",
  supabase: "Sign in to view the Supabase connection",
  vercel: "Sign in to view the Vercel connection",
  cloudflare: "Sign in to view the Cloudflare connection",
  netlify: "Sign in to view the Netlify connection",
  heroku: "Sign in to view the Heroku connection",
  render: "Sign in to view the Render connection",
  digitalocean: "Sign in to view the DigitalOcean connection",
  "mongodb-atlas": "Sign in to view the MongoDB Atlas connection",
  intune: "Sign in to view Microsoft Intune",
  "jamf-pro": "Sign in to view Jamf Pro",
  kandji: "Sign in to view Kandji (Iru)",
  "azure-devops": "Sign in to view the Azure DevOps connection",
  bitbucket: "Sign in to view the Bitbucket Cloud connection",
  gitlab: "Sign in to view the GitLab connection",
  "crowdstrike-falcon": "Sign in to view CrowdStrike Falcon",
  "microsoft-defender-endpoint": "Sign in to view Microsoft Defender for Endpoint",
  datadog: "Sign in to view the Datadog connection",
  knowbe4: "Sign in to view KnowBe4",
  onepassword: "Sign in to view 1Password",
  pagerduty: "Sign in to view PagerDuty",
  bamboohr: "Sign in to view the BambooHR connection",
  deel: "Sign in to view the Deel connection",
  jira: "Sign in to view Jira Cloud",
  linear: "Sign in to view Linear",
  snyk: "Sign in to view Snyk",
  "people-joins": "Sign in to view People joins",
  "setup-check": "Sign in to open Workspace settings",
  migrations: "Sign in to import data",
  connectors: "Sign in to manage connectors",
  notifications: "Sign in to see notifications",
  "connector-coverage": "Sign in to see connector coverage",
  assets: "Sign in to see assets",
  "trust-center": "Sign in to manage the Trust Center",
  github: "Sign in to view the GitHub connection",
  "processing-activities": "Sign in to view processing activities",
  "data-subject-requests": "Sign in to view data subject requests",
  vulnerabilities: "Sign in to view vulnerabilities",
  settings: "Sign in to manage settings",
  privacy: "Sign in to view privacy",
  audits: "Sign in to view audits",
};

const SETUP_HEADING = "Set up Open Compliance";

/**
 * Whether the deployment still needs its first administrator. A failed read offers sign-in, unless
 * the page holds a setup link: then the setup form shows, and the server decides when it is sent.
 */
function useSetupNeeded(withSetupLink: boolean): boolean | "loading" {
  const [needed, setNeeded] = useState<boolean | "loading">("loading");
  useEffect(() => {
    const controller = new AbortController();
    void loadSetupNeeded(withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS)).then(
      (value) => { if (!controller.signal.aborted) setNeeded(value); },
      () => { if (!controller.signal.aborted) setNeeded(withSetupLink); },
    );
    return () => controller.abort();
  }, [withSetupLink]);
  return needed;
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
  const [setupCode] = useState(takeSetupCodeFromLocation);
  const setupNeeded = useSetupNeeded(setupCode !== undefined);
  const [administrator, setAdministrator] = useState<FirstAdministrator | null>(null);
  const [signingIn, setSigningIn] = useState(false);
  const [linkCode] = useState(takeCodeFromLocation);
  // Someone who opened a sign-in link signs in; only the setup screen needs no code of its own.
  const settingUp = setupNeeded === true && !administrator && (setupCode !== undefined || linkCode === undefined);
  const heading = settingUp ? SETUP_HEADING : notFound ? signInHeadings.overview : signInHeadings[view];
  useDocumentTitle(heading);
  const accessEnded = useAccessEndedNotice();
  const invitationCode = administrator?.invitationCode ?? linkCode;
  const [returnNotice] = useState(() => signInReturnNotice(window.location.search));
  const { search, locationHref, onNavigateSearch } = useWorkspaceRoute();
  const sessionEnded = notFound ? undefined : returnedSessionEnded(view, search);
  const requested = sessionEnded ? withoutReturnedReason(search, sessionEnded) : search;
  const unknownHref = notFound ? locationHref : undefined;
  const notice = sessionEnded ? sessionEndedNotice(sessionEnded) : returnNotice;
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
          ? <FirstSetup setupCode={setupCode} onCreated={created} />
          : <RegionSkeleton label="Loading sign-in options" rows={2} />}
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
          invitationCode={invitationCode} />
      )}
    </SignInFrame>
  );
}
