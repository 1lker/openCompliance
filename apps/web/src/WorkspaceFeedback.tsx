import { Divider } from "@astryxdesign/core/Divider";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import "./login.css";
import "./workspace-feedback.css";

type WorkspaceView = "overview" | "evidence" | "roadmap" | "github";

const labels: Record<WorkspaceView, string> = {
  overview: "Loading workspace overview",
  evidence: "Loading evidence",
  roadmap: "Loading roadmap",
  github: "Loading GitHub connection",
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

function PendingRows({ count }: { count: number }) {
  return (
    <VStack gap={0}>
      {Array.from({ length: count }, (_, index) => (
        <VStack key={index} gap={0}>
          {index > 0 && <Divider />}
          <div className="workspace-feedback-row">
            <VStack gap={1}>
              <Placeholder width="min(80%, 15rem)" />
              <Placeholder width="min(65%, 10rem)" height={3} />
            </VStack>
            <Placeholder radius="rounded" />
          </div>
        </VStack>
      ))}
    </VStack>
  );
}

function OverviewPending() {
  return (
    <VStack className="workspace-overview" gap={6}>
      <VStack gap={3}>
        <Placeholder width="min(75%, 10rem)" height={6} />
        <div className="overview-metrics">
          {[0, 1, 2, 3].map((index) => (
            <VStack key={index} gap={1}>
              <Placeholder width="min(90%, 6rem)" height={3} />
              <Placeholder width="var(--spacing-10)" height={8} />
            </VStack>
          ))}
        </div>
      </VStack>
      <Divider />
      <VStack gap={2}>
        <Placeholder width="min(75%, 11rem)" height={6} />
        <PendingRows count={5} />
      </VStack>
    </VStack>
  );
}

function EvidencePending() {
  return (
    <div className="evidence-layout">
      <VStack gap={3}>
        <Placeholder width="min(75%, 8rem)" height={6} />
        <PendingRows count={4} />
      </VStack>
      <VStack gap={6}>
        <VStack gap={2}>
          <Placeholder width="min(80%, 16rem)" height={6} />
          <Placeholder width="min(55%, 11rem)" height={3} />
          <Placeholder width="85%" />
        </VStack>
        <div className="workspace-feedback-metadata">
          <VStack gap={1}>
            <Placeholder width="min(85%, 5rem)" height={3} />
            <Placeholder width="75%" />
          </VStack>
          <VStack gap={1}>
            <Placeholder width="min(85%, 5rem)" height={3} />
            <Placeholder width="95%" />
          </VStack>
        </div>
        <Divider />
        <VStack gap={2}>
          <Placeholder width="var(--spacing-12)" height={5} />
          <Placeholder width="90%" />
        </VStack>
        <VStack gap={2}>
          <Placeholder width="min(75%, 10rem)" height={5} />
          <Placeholder width="85%" />
          <Placeholder width="60%" height={3} />
        </VStack>
      </VStack>
    </div>
  );
}

function RoadmapPending() {
  return (
    <VStack className="roadmap-content" gap={6}>
      <VStack gap={2}>
        <Placeholder width="min(85%, 16rem)" />
        <Placeholder height={2} radius="rounded" />
      </VStack>
      <Divider />
      <VStack gap={2}>
        <Placeholder width="min(75%, 14rem)" height={6} />
        <Placeholder width="min(92%, 20rem)" />
        <PendingRows count={3} />
      </VStack>
    </VStack>
  );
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
  roadmap: RoadmapPending,
  github: ConnectionPending,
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
