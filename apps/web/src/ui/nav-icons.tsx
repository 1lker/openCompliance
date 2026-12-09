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

/** A key: a credential a script presents instead of signing in. */
export function ApiTokensIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="7.5" cy="15.5" r="4.5" />
      <path d="m10.7 12.3 9.3-9.3" />
      <path d="m16 7 3 3" />
      <path d="m18.5 4.5 2 2" />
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

/** A radar sweep inside a circle: imported Prowler AWS scan reports and expected-scope coverage. */
export function ProwlerScansIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="4.5" />
      <path d="M12 12 18.4 5.6" />
      <circle cx="12" cy="12" r="1" fill="currentColor" stroke="none" />
    </NavIcon>
  );
}

/** An arrow entering a tray: importing compliance records from another platform. */
export function MigrationsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 3v12" />
      <path d="m7 10 5 5 5-5" />
      <path d="M5 17v2a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-2" />
    </NavIcon>
  );
}

/** A clipboard with checklist lines: internal audits, management reviews and corrective actions. */
export function InternalAuditsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="8" y="2" width="8" height="4" rx="1" />
      <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2" />
      <path d="M12 11h4" />
      <path d="M12 16h4" />
      <path d="M8 11h.01" />
      <path d="M8 16h.01" />
    </NavIcon>
  );
}

/** A register ledger with columns: records of processing activities under GDPR Article 30. */
export function ProcessingActivitiesIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M3 10h18" />
      <path d="M9 10v10" />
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

/** A person beside a shield: data subject rights requests and privacy deadlines. */
export function DataSubjectRequestsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <circle cx="9" cy="8" r="3.5" />
      <path d="M2.5 20a6.5 6.5 0 0 1 11-4.7" />
      <path d="M17.5 11.5 21 13v3c0 2.5-1.5 4.2-3.5 5-2-.8-3.5-2.5-3.5-5v-3l3.5-1.5Z" />
    </NavIcon>
  );
}

/** A shield with an alert mark: vulnerabilities tracked to closure within policy deadlines. */
export function VulnerabilitiesIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 3 5 6v6c0 4.5 3 7.8 7 9 4-1.2 7-4.5 7-9V6l-7-3Z" />
      <path d="M12 8v4" />
      <path d="M12 16h.01" />
    </NavIcon>
  );
}

/** A shield with a check: security documents and subprocessors published on the Trust Center. */
export function TrustCenterIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
      <path d="m9 12 2 2 4-4" />
    </NavIcon>
  );
}

/** A document with a check mark: ISO 27001 ISMS Statement of Applicability, risk treatment and clauses 4–10. */
export function Iso27001IsmsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M6 3h8l4 4v14H6V3Z" />
      <path d="M14 3v4h4" />
      <path d="m9.5 14 2 2 3.5-4" />
    </NavIcon>
  );
}

/** A shield with an exclamation mark: security incidents and personal data breaches. */
export function IncidentsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
      <path d="M12 8v4" />
      <path d="M12 16h.01" />
    </NavIcon>
  );
}

/** An archive box with a clock mark: evidence retention schedules, legal holds and tombstones. */
export function EvidenceRetentionIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="3" y="4" width="18" height="4" rx="1" />
      <path d="M5 8v10a2 2 0 0 0 2 2h4.5" />
      <path d="M19 8v4" />
      <circle cx="17" cy="17" r="4" />
      <path d="M17 15.2V17l1.2 1.2" />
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
  return <DataSubjectRequestsIcon {...props} />;
}

/** A clipboard with a check mark: audit engagements, internal audits and external findings. */
export function AuditsIcon(props: SVGProps<SVGSVGElement>) {
  return (
    <NavIcon {...props}>
      <rect x="8" y="2" width="8" height="4" rx="1" />
      <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2" />
      <path d="m9 12 2 2 4-4" />
      <path d="M9 17h6" />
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
