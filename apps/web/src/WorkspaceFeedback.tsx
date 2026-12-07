import { Divider } from "@astryxdesign/core/Divider";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { providerDisplay } from "./connectors/providerDisplay";
import type { WorkspaceView } from "./workspace-session/types";
import "./login.css";
import "./workspace-feedback.css";

const labels: Record<WorkspaceView, string> = {
  overview: "Loading workspace overview",
  evidence: "Loading evidence",
  engagements: "Loading audit engagements",
  findings: "Loading external findings",
  "internal-audits": "Loading internal audits",
  controls: "Loading controls",
  "program-scope": "Loading program scope",
  "risk-register": "Loading risk register",
  incidents: "Loading incidents",
  vendors: "Loading vendors",
  changes: "Loading changes",
  "applicability-statements": "Loading applicability statements",
  policies: "Loading policies",
  frameworks: "Loading frameworks",
  tests: "Loading tests",
  "assigned-policies": "Loading assigned policies",
  members: "Loading members",
  "api-tokens": "Loading API tokens",
  "my-work": "Loading my work",
  activity: "Loading workspace activity",
  github: "Loading GitHub connection",
  "google-workspace": "Loading Google Workspace",
  "google-cloud": "Loading Google Cloud",
  slack: "Loading Slack",
  "email-domains": "Loading email domains",
  azure: "Loading Azure connection",
  aws: "Loading the AWS account",
  entra: "Loading Microsoft Entra ID",
  okta: "Loading the Okta connection",
  rippling: "Loading the Rippling connection",
  "setup-check": "Running the setup check",
  migrations: "Loading migrations",
  connectors: "Loading connectors",
  notifications: "Loading notifications",
  "connector-coverage": "Loading connector coverage",
  "processing-activities": "Loading processing activities",
  "data-subject-requests": "Loading data subject requests",
  vulnerabilities: "Loading vulnerabilities",
  "trust-center": "Loading Trust Center",
};

function PendingContent({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="workspace-feedback">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true" className="workspace-feedback-content">{children}</div>
      </div>
    </div>
  );
}

function Placeholder({
  width = "100%",
  height = 4,
  radius = 1,
}: {
  width?: string;
  height?: number;
  radius?: SkeletonRadius;
}) {
  return (
    <Skeleton
      className="workspace-feedback-shape"
      width={width}
      height={"var(--spacing-" + height + ")"}
      radius={radius}
    />
  );
}

function PendingRows({ count, framed = false }: { count: number; framed?: boolean }) {
  return (
    <VStack gap={0} className={framed ? "workspace-feedback-framed-rows" : undefined}>
      {Array.from({ length: count }, (_, index) => (
        <VStack key={index} gap={0}>
          {index > 0 && <Divider />}
          <div className="workspace-feedback-row">
            <VStack gap={1}>
              <Placeholder width={index % 2 === 0 ? "min(82%, 15rem)" : "min(68%, 12.5rem)"} />
              <Placeholder width={index % 2 === 0 ? "min(58%, 10rem)" : "min(50%, 8.5rem)"} height={3} />
            </VStack>
            <Placeholder width="min(100%, 5.5rem)" height={5} radius="rounded" />
          </div>
        </VStack>
      ))}
    </VStack>
  );
}

function OverviewPending() {
  return (
    <VStack className="workspace-overview" gap={5}>
      <VStack gap={2}>
        <div className="workspace-feedback-section-header">
          <Placeholder width="min(75%, 9.5rem)" height={6} />
          <Placeholder width="min(60%, 10rem)" height={3} />
        </div>
        <div className="overview-metrics">
          {[0, 1, 2, 3].map((index) => (
            <div key={index} className="overview-metric-card workspace-feedback-card">
              <Placeholder width="min(85%, 6.5rem)" height={3} />
              <Placeholder width="var(--spacing-10)" height={8} />
              <Placeholder width="min(70%, 5.5rem)" height={3} />
            </div>
          ))}
        </div>
      </VStack>

      <VStack gap={2}>
        <div className="workspace-feedback-section-header">
          <Placeholder width="min(75%, 10.5rem)" height={6} />
          <Placeholder width="min(45%, 7rem)" height={3} />
        </div>
        <div className="overview-ledger">
          <div className="workspace-feedback-column-strip">
            <Placeholder width="min(70%, 8rem)" height={3} />
            <Placeholder width="min(100%, 4.5rem)" height={3} />
          </div>
          <PendingRows count={5} framed />
        </div>
      </VStack>
    </VStack>
  );
}

function CheckDetailPlaceholder() {
  return (
    <VStack gap={6} className="evidence-detail-sheet workspace-feedback-sheet">
      <VStack gap={3}>
        <Placeholder width="min(82%, 17rem)" height={6} />
        <div className="workspace-feedback-badges">
          <Placeholder width="6.5rem" height={5} radius="rounded" />
          <Placeholder width="8rem" height={5} radius={1} />
        </div>
        <VStack gap={1}>
          <Placeholder width="94%" />
          <Placeholder width="68%" />
        </VStack>
      </VStack>

      <div className="evidence-metadata-panel workspace-feedback-metadata">
        <VStack gap={1}>
          <Placeholder width="min(80%, 5rem)" height={3} />
          <Placeholder width="min(90%, 11rem)" />
        </VStack>
        <VStack gap={1}>
          <Placeholder width="min(80%, 4.5rem)" height={3} />
          <Placeholder width="min(95%, 12rem)" />
        </VStack>
      </div>

      <Divider />

      <VStack gap={2}>
        <Placeholder width="var(--spacing-12)" height={5} />
        <Placeholder width="92%" />
      </VStack>

      <VStack gap={3}>
        <Placeholder width="min(70%, 8.5rem)" height={5} />
        <VStack gap={0}>
          {[0, 1].map((index) => (
            <VStack key={index} gap={0}>
              {index > 0 && <Divider />}
              <div className="workspace-feedback-observation">
                <Placeholder width="var(--spacing-4)" height={4} radius="rounded" />
                <VStack gap={1}>
                  <Placeholder width={index === 0 ? "min(78%, 13rem)" : "min(66%, 11rem)"} />
                  <Placeholder width="94%" height={3} />
                  <Placeholder width="min(65%, 12rem)" height={3} />
                </VStack>
              </div>
            </VStack>
          ))}
        </VStack>
      </VStack>
    </VStack>
  );
}

/** The detail pane of Evidence while one check's detail is read; the list beside it stays. */
export function CheckDetailPending() {
  return (
    <PendingContent label="Loading check">
      <CheckDetailPlaceholder />
    </PendingContent>
  );
}

function EvidencePending() {
  return (
    <div className="evidence-layout">
      <div className="evidence-list-panel workspace-feedback-panel">
        <div className="workspace-feedback-panel-header">
          <Placeholder width="min(70%, 6rem)" height={5} />
        </div>
        <div className="workspace-feedback-column-strip">
          <Placeholder width="min(65%, 5rem)" height={3} />
          <Placeholder width="min(100%, 4rem)" height={3} />
        </div>
        <PendingRows count={4} framed />
      </div>

      <CheckDetailPlaceholder />
    </div>
  );
}

function SplitWorkspacePending({ panelWidth, rowCount }: { panelWidth: string; rowCount: number }) {
  return (
    <div className="evidence-layout">
      <div className="evidence-list-panel workspace-feedback-panel">
        <div className="workspace-feedback-panel-header">
          <Placeholder width={panelWidth} height={5} />
        </div>
        <div className="workspace-feedback-column-strip">
          <Placeholder width="min(65%, 6rem)" height={3} />
          <Placeholder width="min(100%, 4.5rem)" height={3} />
        </div>
        <PendingRows count={4} framed />
      </div>

      <VStack gap={6} className="evidence-detail-sheet workspace-feedback-sheet">
        <VStack gap={3}>
          <Placeholder width="min(82%, 17rem)" height={6} />
          <div className="workspace-feedback-badges">
            <Placeholder width="6.5rem" height={5} radius="rounded" />
            <Placeholder width="8.5rem" height={5} radius={1} />
          </div>
          <VStack gap={1}>
            <Placeholder width="94%" />
            <Placeholder width="68%" />
          </VStack>
        </VStack>

        <div className="evidence-metadata-panel workspace-feedback-metadata">
          <VStack gap={1}>
            <Placeholder width="min(80%, 5.5rem)" height={3} />
            <Placeholder width="min(90%, 11rem)" />
          </VStack>
          <VStack gap={1}>
            <Placeholder width="min(80%, 5rem)" height={3} />
            <Placeholder width="min(95%, 12rem)" />
          </VStack>
        </div>

        <Divider />

        <VStack gap={3}>
          <Placeholder width="min(70%, 9rem)" height={5} />
          <PendingRows count={rowCount} />
        </VStack>
      </VStack>
    </div>
  );
}

function EngagementsPending() {
  return <SplitWorkspacePending panelWidth="min(70%, 9.5rem)" rowCount={3} />;
}

function FindingsPending() {
  return <SplitWorkspacePending panelWidth="min(70%, 9rem)" rowCount={2} />;
}

function ConnectionPending() {
  return (
    <VStack className="workspace-feedback-connection" gap={6}>
      <VStack gap={1}>
        <Placeholder width="var(--spacing-12)" height={3} />
        <Placeholder width="min(75%, 12rem)" />
      </VStack>
      <VStack gap={4}>
        <Placeholder width="min(80%, 12rem)" height={6} />
        <Placeholder height={11} radius={2} />
        <Placeholder width="min(80%, 10rem)" height={11} radius={2} />
      </VStack>
      <Divider />
      <VStack gap={4}>
        <Placeholder width="min(80%, 12rem)" height={6} />
        <div className="workspace-feedback-metadata">
          <Placeholder height={11} radius={2} />
          <Placeholder height={11} radius={2} />
        </div>
      </VStack>
    </VStack>
  );
}

const layout = {
  overview: OverviewPending,
  evidence: EvidencePending,
  engagements: EngagementsPending,
  findings: FindingsPending,
  "internal-audits": () => <PendingRows count={5} framed />,
  controls: FindingsPending,
  "program-scope": () => <PendingRows count={5} framed />,
  "risk-register": () => <PendingRows count={5} framed />,
  incidents: () => <PendingRows count={5} framed />,
  vendors: () => <PendingRows count={5} framed />,
  changes: () => <PendingRows count={5} framed />,
  "applicability-statements": () => <PendingRows count={5} framed />,
  policies: () => <PendingRows count={5} framed />,
  "assigned-policies": () => <PendingRows count={5} framed />,
  members: () => <PendingRows count={5} framed />,
  "api-tokens": () => <PendingRows count={3} framed />,
  "my-work": () => <PendingRows count={5} framed />,
  activity: () => <PendingRows count={5} framed />,
  github: ConnectionPending,
  frameworks: () => <PendingRows count={5} framed />,
  tests: () => <PendingRows count={3} framed />,
  "google-workspace": ConnectionPending,
  "google-cloud": ConnectionPending,
  slack: ConnectionPending,
  "email-domains": () => <PendingRows count={3} framed />,
  azure: ConnectionPending,
  aws: ConnectionPending,
  entra: ConnectionPending,
  okta: ConnectionPending,
  rippling: ConnectionPending,
  "setup-check": () => <PendingRows count={6} framed />,
  migrations: () => <PendingRows count={5} framed />,
  connectors: () => <PendingRows count={Object.keys(providerDisplay).length} />,
  notifications: () => <PendingRows count={6} framed />,
  "connector-coverage": () => <PendingRows count={4} framed />,
  "processing-activities": () => <PendingRows count={5} framed />,
  "data-subject-requests": () => <PendingRows count={5} framed />,
  vulnerabilities: () => <PendingRows count={5} framed />,
  "trust-center": () => <PendingRows count={4} framed />,
};

export function WorkspacePending({ view }: { view: WorkspaceView }) {
  const Layout = layout[view];
  return (
    <PendingContent label={labels[view]}>
      <Layout />
    </PendingContent>
  );
}

export function WorkspaceEntryPending({ appearanceMenu }: { appearanceMenu: ReactNode }) {
  return (
    <div className="workspace-sign-in">
      <header className="workspace-sign-in-header">
        <Text as="span" weight="semibold">Open Compliance</Text>
        {appearanceMenu}
      </header>
      <main className="workspace-sign-in-main workspace-entry-pending-main">
        <PendingContent label="Loading workspace">
          <Placeholder width="var(--spacing-12)" height={3} radius="rounded" />
        </PendingContent>
      </main>
    </div>
  );
}
