import type { SVGProps } from "react";

function NavIcon({ children, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      width="1em"
      height="1em"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      {children}
    </svg>
  );
}

/** Stacked layers: a framework is a set of requirement levels. */
export function FrameworksIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 3 3 8l9 5 9-5-9-5Z" />
      <path d="m3 12.5 9 5 9-5" />
      <path d="m3 17 9 5 9-5" />
    </NavIcon>
  );
}

/** A page with a folded corner and text lines. */
export function PoliciesIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M6 3h8l4 4v14H6V3Z" />
      <path d="M14 3v4h4" />
      <path d="M9 12h6" />
      <path d="M9 16h6" />
    </NavIcon>
  );
}

/** A bulleted list: the statement lists which controls apply. */
export function ApplicabilityIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M9 6h11" />
      <path d="M9 12h11" />
      <path d="M9 18h11" />
      <path d="M4 6h.01" />
      <path d="M4 12h.01" />
      <path d="M4 18h.01" />
    </NavIcon>
  );
}

/** Two people: the workspace's members. */
export function MembersIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="9" cy="8" r="3.5" />
      <path d="M2.5 20a6.5 6.5 0 0 1 13 0" />
      <path d="M15.5 4.6a3.5 3.5 0 0 1 0 6.8" />
      <path d="M18 14.4a6.5 6.5 0 0 1 3.5 5.6" />
    </NavIcon>
  );
}

/** A directory card with a person and text lines: the Google Workspace directory. */
export function GoogleWorkspaceIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="3" y="4.5" width="18" height="15" rx="2" />
      <circle cx="9" cy="10.5" r="2" />
      <path d="M5.8 16c.6-1.6 1.8-2.4 3.2-2.4s2.6.8 3.2 2.4" />
      <path d="M15 10h3" />
      <path d="M15 14h3" />
    </NavIcon>
  );
}

/** A cloud: the Google Cloud projects the connector reads. */
export function GoogleCloudIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M7 18h10a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.1 9.4 4.3 4.3 0 0 0 7 18Z" />
    </NavIcon>
  );
}

/** A channel mark: the connected Slack workspace. */
export function SlackIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M9 4 7 20" />
      <path d="M17 4l-2 16" />
      <path d="M4 9h16" />
      <path d="M3 15h16" />
    </NavIcon>
  );
}

/** An envelope: the mail domains whose records are read from public DNS. */
export function EmailDomainsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="3" y="5.5" width="18" height="13" rx="2" />
      <path d="M3.5 7.5 12 13l8.5-5.5" />
    </NavIcon>
  );
}

/** A cloud: the Azure subscriptions the tests read. */
export function AzureIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M7 18.5a4.5 4.5 0 0 1-.6-8.96 6 6 0 0 1 11.5 1.46A3.75 3.75 0 0 1 17.25 18.5Z" />
    </NavIcon>
  );
}

/** A cloud over a baseline: the connected AWS account. */
export function AwsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M7 18.5h10.5a4 4 0 0 0 .6-7.96A6 6 0 0 0 6.6 9.6 4.5 4.5 0 0 0 7 18.5Z" />
    </NavIcon>
  );
}

/** A shield around a person: the directory identities the Microsoft Entra connection checks. */
export function EntraIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 3 5 5.8v5.7c0 4.3 2.8 8 7 9.5 4.2-1.5 7-5.2 7-9.5V5.8L12 3Z" />
      <circle cx="12" cy="10" r="2.2" />
      <path d="M8.6 16.2c.7-1.6 1.9-2.4 3.4-2.4s2.7.8 3.4 2.4" />
    </NavIcon>
  );
}

/** A key: the identity provider whose administrators sign in with more than a password. */
export function OktaIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M10.5 13.5a4 4 0 1 1 2-2" />
      <path d="M12.5 11.5 21 20" />
      <path d="M17.5 16.5 19 15" />
      <path d="M15 14l1.5-1.5" />
    </NavIcon>
  );
}

/** A pulse line: the live health of this installation's setup. */
export function SetupCheckIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
    </NavIcon>
  );
}

/** A building with a door: an outside organisation the team depends on. */
export function VendorsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M4 21V5l8-2v18" />
      <path d="M12 9h8v12" />
      <path d="M3 21h18" />
      <path d="M8 8v.01M8 12v.01M8 16v.01M16 13v.01M16 17v.01" />
    </NavIcon>
  );
}

/** A plug: the connectors that collect evidence from other systems. */
export function ConnectorsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M9 2v5" />
      <path d="M15 2v5" />
      <path d="M6 7h12v4a6 6 0 0 1-12 0V7Z" />
      <path d="M12 17v5" />
    </NavIcon>
  );
}

/** One connector reaching several requirements: what a connector would test. */
export function ConnectorCoverageIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="5.5" cy="12" r="2.5" />
      <circle cx="18.5" cy="5.5" r="2.5" />
      <circle cx="18.5" cy="12" r="2.5" />
      <circle cx="18.5" cy="18.5" r="2.5" />
      <path d="M8 12h8" />
      <path d="M7.7 10.7 16.3 6.8" />
      <path d="M7.7 13.3 16.3 17.2" />
    </NavIcon>
  );
}

/** A bell: messages the server sends about due and failed work. */
export function NotificationsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M10.3 21a2 2 0 0 0 3.4 0" />
      <path d="M3.3 15.3A1 1 0 0 0 4 17h16a1 1 0 0 0 .7-1.7C19.4 14 18 12.5 18 8A6 6 0 0 0 6 8c0 4.5-1.4 6-2.7 7.3" />
    </NavIcon>
  );
}

/** A flask: the tests each connected source runs. */
export function TestsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M9 3h6" />
      <path d="M10 3v6.5L4.6 18.4A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.4-2.6L14 9.5V3" />
      <path d="M7 15h10" />
    </NavIcon>
  );
}
