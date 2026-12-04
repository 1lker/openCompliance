import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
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
  const { rollUp, lastVerifiedAt, repositories } = report;
  return (
    <>
      <VStack gap={0.5}>
        <Text as="p" hasTabularNumbers>
          {rollUp.complete} of {rollUp.selected} selected repositories complete
        </Text>
        <Text as="p" type="supporting">
          {lastVerifiedAt ? <>Last verified <DateText value={lastVerifiedAt} withTime /></> : "Not verified yet."}
        </Text>
      </VStack>
      {repositories.length > 0
        ? <RepositoryTable repositories={repositories} onDecide={onDecide} />
        : (
          <EmptyState isCompact headingLevel={3} title="No repositories listed"
            description="Verify repositories to list what the GitHub App installation reaches." />
        )}
    </>
  );
}

/**
 * The Repositories and Not covered sections of the GitHub connection: what the installation reached at the last
 * verification with each decision, and what still needs one. A decision is made in a side panel.
 */
export default function GitHubRepositories({ scope, repositories, onAccessFailure }: {
  scope: RepositoryScope;
  repositories: Repositories;
  onAccessFailure: (failure: unknown) => boolean;
}) {
  const repositoriesHeading = useId();
  const notCoveredHeading = useId();
  const heading = useRef<HTMLHeadingElement>(null);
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
      if (document.activeElement === null || document.activeElement === document.body) heading.current?.focus();
    });
  }

  return (
    <>
      <VStack as="section" aria-labelledby={repositoriesHeading} gap={3}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={2} id={repositoriesHeading} ref={heading} tabIndex={-1}>Repositories</Heading>
          <Button label="Verify repositories" variant="secondary" isLoading={verifying}
            isDisabled={state.kind === "unavailable"} onClick={() => void verify()} />
        </HStack>
        {state.kind === "loading" && <Spinner label="Loading repositories" />}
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
      </VStack>
      {report && (report.repositories.length > 0 || report.notCovered.length > 0) && (
        <VStack as="section" aria-labelledby={notCoveredHeading} gap={3}>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Heading level={2} id={notCoveredHeading}>Not covered</Heading>
            <Text type="supporting" hasTabularNumbers>{plural(report.notCovered.length)}</Text>
          </HStack>
          {report.notCovered.length > 0
            ? <NotCoveredTable items={report.notCovered} onDecide={(item: NotCovered) => setDeciding({ repositoryId: item.repositoryId })} />
            : <Text as="p" color="secondary">Every repository the installation reaches is selected or out of scope.</Text>}
        </VStack>
      )}
      {target && (
        <RepositoryDecisionDrawer key={target.repositoryId} repository={target} change={targetChange} access={access}
          onAccessError={onAccessFailure} onDecide={decide} onDecided={decided} onClose={() => setDeciding(undefined)} />
      )}
    </>
  );
}
