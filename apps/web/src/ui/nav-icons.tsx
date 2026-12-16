import { Icon } from "@astryxdesign/core/Icon";
import type { ComponentProps, SVGProps } from "react";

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

/**
 * A rail item's icon at the Astryx default size (20). `SideNavItem` draws a bare icon prop at `sm`
 * (16); passing it as an element keeps the item's own colour rule (muted at rest, inherited when current).
 */
export function RailItemIcon({
  icon,
  isSelected,
}: {
  icon: ComponentProps<typeof Icon>["icon"];
  isSelected: boolean;
}) {
  return <Icon icon={icon} size="md" color={isSelected ? "inherit" : "secondary"} />;
}

/** A tray: the events a member chose to see in the app. */
export function InboxIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <polyline points="22 12 16 12 14 15 10 15 8 12 2 12" />
      <path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" />
    </NavIcon>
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

export function GovernanceIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 3v17M7 20h10M3 6h18" />
      <path d="m6 6-4 8a5 5 0 0 0 8 0L6 6Zm12 0-4 8a5 5 0 0 0 8 0l-4-8Z" />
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

/** A clipboard with a check mark: controlled changes made outside a code host. */
export function ChangesIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="8" y="2" width="8" height="4" rx="1" />
      <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2" />
      <path d="m9 14 2 2 4-4" />
    </NavIcon>
  );
}

/** A bug: vulnerabilities tracked to closure within policy deadlines. */
export function VulnerabilitiesIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="7" y="7" width="10" height="14" rx="5" />
      <path d="M12 12v9" />
      <path d="m9 3 1.5 2.5M15 3l-1.5 2.5" />
      <path d="M3 14h4M17 14h4" />
      <path d="m4 8 3.5 2M20 8l-3.5 2" />
      <path d="m4 21 3.5-2.5M20 21l-3.5-2.5" />
    </NavIcon>
  );
}

/** A globe: security documents and subprocessors published on the public Trust Center. */
export function TrustCenterIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18" />
      <ellipse cx="12" cy="12" rx="4" ry="9" />
    </NavIcon>
  );
}

/** A warning light: security incidents and personal data breaches. */
export function IncidentsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M7 18v-5a5 5 0 0 1 10 0v5" />
      <rect x="5" y="18" width="14" height="3" rx="1" />
      <path d="M12 2v2" />
      <path d="m4.5 5.5 1.5 1.5M19.5 5.5 18 7" />
      <path d="M2 13h2M20 13h2" />
    </NavIcon>
  );
}

/** A gear: workspace settings, members, API tokens, notifications, scope, retention, activity and import. */
export function SettingsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c0 .66.39 1.26 1 1.51.2.08.41.12.63.12H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" />
    </NavIcon>
  );
}

/** A person beside a shield: privacy requests and records of processing activities. */
export function PrivacyIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="9" cy="8" r="3.5" />
      <path d="M2.5 20a6.5 6.5 0 0 1 11-4.7" />
      <path d="M17.5 11.5 21 13v3c0 2.5-1.5 4.2-3.5 5-2-.8-3.5-2.5-3.5-5v-3l3.5-1.5Z" />
    </NavIcon>
  );
}

/** A page under a magnifier: audit engagements, internal audits and external findings. */
export function AuditsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M10 21H6V3h8l4 4v3" />
      <path d="M14 3v4h4" />
      <circle cx="15.5" cy="16.5" r="3.5" />
      <path d="m18 19 2.5 2.5" />
    </NavIcon>
  );
}

/** A key: dated reviews of who can sign in to a system. */
export function AccessReviewsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="8" cy="15" r="4" />
      <path d="M10.8 12.2 20 3" />
      <path d="m17 6 3 3" />
      <path d="m14 9 2 2" />
    </NavIcon>
  );
}

/** Contrast circle for the Appearance trigger. */
export function AppearanceGlyph() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M12 3a9 9 0 0 1 0 18Z" fill="currentColor" stroke="none" />
    </svg>
  );
}

/** Home: a house, so it reads as the start page and not as a layout or a sidebar. */
export function HomeIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M15 21v-8a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v8" />
      <path d="M3 10a2 2 0 0 1 .7-1.5l7-6a2 2 0 0 1 2.6 0l7 6a2 2 0 0 1 .7 1.5v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
    </NavIcon>
  );
}

/** Design B section icon: an archive box, the evidence the workspace keeps. */
export function EvidenceSectionIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="3" y="4" width="18" height="5" rx="1.5" />
      <path d="M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9" />
      <path d="M10 13h4" />
    </NavIcon>
  );
}

/** Design B section icon: a shield with a check, the program of controls and policies. */
export function ProgramSectionIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 3 5 6v5c0 4.5 3 8.2 7 10 4-1.8 7-5.5 7-10V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </NavIcon>
  );
}
