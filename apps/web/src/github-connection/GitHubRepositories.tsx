import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { NotCovered, Repository, RepositoryDecision, RepositoryReport, RepositoryScope } from "./repositories";
import RepositoryDecisionDrawer from "./RepositoryDecisionDrawer";
import { NotCoveredTable, RepositoryTable } from "./RepositoryTables";
import type { Repositories } from "./useRepositories";

const decisionToasts: Record<RepositoryDecision, string> = {
  selected: "Repository selected.",
  out_of_scope: "Repository marked out of scope.",
};

function plural(count: number) {
  return `${count} ${count === 1 ? "repository" : "repositories"}`;
}

function Listing({ report, onDecide }: { report: RepositoryReport; onDecide: (repository: Repository) => void }) {
  const { repositories } = report;
  return repositories.length > 0
    ? <RepositoryTable repositories={repositories} onDecide={onDecide} />
    : (
      <EmptyState isCompact headingLevel={3} title="No repositories listed"
        description="Verify repositories to list what the GitHub App installation reaches." />
    );
}

/** The decision side panel, mounted in the page's `overlays` slot so region dividers ignore it. */
export function GitHubRepositoryDecisionOverlay({
  scope,
  repositories,
  repositoryId,
  repositoriesHeading,
  onAccessFailure,
  onClose,
}: {
  scope: RepositoryScope;
  repositories: Repositories;
  repositoryId: string | undefined;
  repositoriesHeading: string;
  onAccessFailure: (failure: unknown) => boolean;
  onClose: () => void;
}) {
  const toast = useActionToast();
  const access = useMemo<WorkspaceAccess>(
    () => ({ workspaceId: scope.workspaceId, memberId: scope.memberId, role: "operator" }),
    [scope.workspaceId, scope.memberId],
  );
  const report = repositories.state.kind === "ready" ? repositories.state.report : undefined;
  const target = repositoryId ? report?.repositories.find((repository) => repository.repositoryId === repositoryId) : undefined;
  const targetChange = repositoryId ? report?.notCovered.find((item) => item.repositoryId === repositoryId) : undefined;

  if (!target) return null;

  function decided(decision: RepositoryDecision) {
    onClose();
    toast.done(decisionToasts[decision]);
    // The row that opened the panel may have left its list; the heading takes focus so it is not lost.
    requestAnimationFrame(() => {
      if (document.activeElement === null || document.activeElement === document.body) {
        document.getElementById(repositoriesHeading)?.focus();
      }
    });
  }

  return (
    <RepositoryDecisionDrawer
      key={target.repositoryId}
      repository={target}
      change={targetChange}
      access={access}
      onAccessError={onAccessFailure}
      onDecide={repositories.decide}
      onDecided={decided}
      onClose={onClose}
    />
  );
}

/**
 * The Repositories and Not covered sections of the GitHub connection: what the installation reached at the last
 * verification with each decision, and what still needs one. A decision is made in a side panel.
 */
export default function GitHubRepositories({
  repositories,
  headingId,
  disconnected = false,
  onSelectRepository,
}: {
  repositories: Repositories;
  headingId: string;
  disconnected?: boolean;
  onSelectRepository: (repositoryId: string) => void;
}) {
  const { state, verifying, reload, verify } = repositories;
  const report = state.kind === "ready" ? state.report : undefined;

  const verifyButton = (
    <Button
      label="Verify repositories"
      variant="secondary"
      isLoading={verifying}
      isDisabled={disconnected || state.kind === "unavailable"}
      onClick={() => void verify()}
    />
  );

  return (
    <>
      <Region
        title="Repositories"
        headingId={headingId}
        isFocusTarget
        meta={report
          ? (report.lastVerifiedAt
            ? <>Last verified <DateText value={report.lastVerifiedAt} withTime /></>
            : "Not verified yet")
          : undefined}
        description={report
          ? `${report.rollUp.complete} of ${report.rollUp.selected} selected repositories complete`
          : undefined}
        actions={verifyButton}
      >
        {state.kind === "loading" && <RegionSkeleton label="Loading repositories" />}
        {state.kind === "error" && (
          <Banner status="error" role="alert" title="Could not load repositories"
            endContent={<Button label="Retry" onClick={reload} />} />
        )}
        {state.kind === "unavailable" && (
          <EmptyState isCompact headingLevel={3} title="GitHub connection required"
            description="Configure a GitHub App installation in your deployment to list its repositories." />
        )}
        {report && (
          <Listing report={report} onDecide={(repository) => onSelectRepository(repository.repositoryId)} />
        )}
      </Region>
      {report && (report.repositories.length > 0 || report.notCovered.length > 0) && (
        <Region title="Not covered" meta={plural(report.notCovered.length)}>
          {report.notCovered.length > 0
            ? <NotCoveredTable items={report.notCovered} onDecide={(item: NotCovered) => onSelectRepository(item.repositoryId)} />
            : <Text as="p" color="secondary">Every repository the installation reaches is selected or out of scope.</Text>}
        </Region>
      )}
    </>
  );
}
