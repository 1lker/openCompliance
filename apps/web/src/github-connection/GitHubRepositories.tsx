import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import type { NotCovered, Repository, RepositoryDecision, RepositoryReport, RepositoryScope } from "./repositories";
import RepositoryDecisionDrawer from "./RepositoryDecisionDrawer";
import { NotCoveredTable, RepositoryTable } from "./RepositoryTables";
import type { Repositories } from "./useRepositories";

const decisionToasts: Record<RepositoryDecision, string> = {
  selected: "Repository selected.",
  out_of_scope: "Repository marked out of scope.",
};

type Deciding = { repositoryId: string };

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

/**
 * The Repositories and Not covered sections of the GitHub connection: what the installation reached at the last
 * verification with each decision, and what still needs one. A decision is made in a side panel.
 */
export default function GitHubRepositories({ scope, repositories, disconnected = false, onAccessFailure }: {
  scope: RepositoryScope;
  repositories: Repositories;
  disconnected?: boolean;
  onAccessFailure: (failure: unknown) => boolean;
}) {
  const repositoriesHeading = useId();
  const isNarrow = useIsNarrow();
  const toast = useActionToast();
  const [deciding, setDeciding] = useState<Deciding>();
  const { state, verifying, reload, verify, decide } = repositories;
  const access = useMemo<WorkspaceAccess>(
    () => ({ workspaceId: scope.workspaceId, memberId: scope.memberId, role: "operator" }),
    [scope.workspaceId, scope.memberId],
  );
  const report = state.kind === "ready" ? state.report : undefined;
  const target = report?.repositories.find((repository) => repository.repositoryId === deciding?.repositoryId);
  const targetChange = report?.notCovered.find((item) => item.repositoryId === deciding?.repositoryId);

  function decided(decision: RepositoryDecision) {
    setDeciding(undefined);
    toast.done(decisionToasts[decision]);
    // The row that opened the panel may have left its list; the heading takes focus so it is not lost.
    requestAnimationFrame(() => {
      if (document.activeElement === null || document.activeElement === document.body) {
        document.getElementById(repositoriesHeading)?.focus();
      }
    });
  }

  const verifyButton = (
    <Button
      label="Verify repositories"
      variant="secondary"
      width={isNarrow ? "100%" : undefined}
      isLoading={verifying}
      isDisabled={disconnected || state.kind === "unavailable"}
      onClick={() => void verify()}
    />
  );

  return (
    <>
      <Region
        title="Repositories"
        headingId={repositoriesHeading}
        isFocusTarget
        meta={report
          ? (report.lastVerifiedAt
            ? <>Last verified <DateText value={report.lastVerifiedAt} withTime /></>
            : "Not verified yet")
          : undefined}
        description={report
          ? `${report.rollUp.complete} of ${report.rollUp.selected} selected repositories complete`
          : undefined}
        actions={isNarrow ? undefined : verifyButton}
      >
        {isNarrow && <VStack gap={2}>{verifyButton}</VStack>}
        {state.kind === "loading" && <Skeleton height="6rem" />}
        {state.kind === "error" && (
          <Banner status="error" role="alert" title="Could not load repositories"
            endContent={<Button label="Retry" onClick={reload} />} />
        )}
        {state.kind === "unavailable" && (
          <EmptyState isCompact headingLevel={3} title="GitHub connection required"
            description="Configure a GitHub App installation in your deployment to list its repositories." />
        )}
        {report && (
          <Listing report={report} onDecide={(repository) => setDeciding({ repositoryId: repository.repositoryId })} />
        )}
      </Region>
      {report && (report.repositories.length > 0 || report.notCovered.length > 0) && (
        <Region title="Not covered" meta={plural(report.notCovered.length)}>
          {report.notCovered.length > 0
            ? <NotCoveredTable items={report.notCovered} onDecide={(item: NotCovered) => setDeciding({ repositoryId: item.repositoryId })} />
            : <Text as="p" color="secondary">Every repository the installation reaches is selected or out of scope.</Text>}
        </Region>
      )}
      {target && (
        <RepositoryDecisionDrawer key={target.repositoryId} repository={target} change={targetChange} access={access}
          onAccessError={onAccessFailure} onDecide={decide} onDecided={decided} onClose={() => setDeciding(undefined)} />
      )}
    </>
  );
}
