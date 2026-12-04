import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { HealthText } from "../connectors/ConnectorTable";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { collectionFailureMessage } from "./verification";
import type { NotCovered, Repository, RepositoryCoverage } from "./repositories";

const coverageKinds: Record<RepositoryCoverage, Coverage> = {
  complete: "covered",
  incomplete: "partial",
  not_collected: "not_started",
  not_covered: "not_covered",
};

function RepositoryName({ repository }: { repository: Repository }) {
  return (
    <VStack gap={0.5}>
      <Text><Code size="inherit">{repository.fullName}</Code></Text>
      {repository.previousNames.length > 0 && (
        <Text type="supporting">Previously <Code size="inherit">{repository.previousNames.join(", ")}</Code></Text>
      )}
      {repository.archived && <Text type="supporting">Archived on GitHub</Text>}
      {!repository.accessible && <Text type="supporting">No longer listed by GitHub</Text>}
    </VStack>
  );
}

function DecisionCell({ repository }: { repository: Repository }) {
  const { decision, scopeEntry, reason, decidedBy, decidedAt, decidedAtUpgrade } = repository;
  return (
    <VStack gap={0.5}>
      <LifecycleText kind="repository" state={decision ?? "undecided"}
        detail={scopeEntry?.name ?? (decision === "selected" ? "No scope entry" : undefined)} />
      {decision === "out_of_scope" && reason && <Text type="supporting">{reason}</Text>}
      {decidedBy ? (
        <Text type="supporting">
          By <bdi>{personInSentence(decidedBy)}</bdi>{decidedAt && <>, <DateText value={decidedAt} /></>}
        </Text>
      ) : decidedAtUpgrade && <Text type="supporting">Selected when this deployment upgraded</Text>}
    </VStack>
  );
}

function CoverageCell({ repository }: { repository: Repository }) {
  return repository.coverage
    ? <CoverageText coverage={coverageKinds[repository.coverage]} />
    : <Text type="supporting">Not selected</Text>;
}

function WindowCell({ repository }: { repository: Repository }) {
  const { lastWindow, checkpoint } = repository;
  if (!lastWindow) return <Text type="supporting">No window recorded</Text>;
  return (
    <VStack gap={0.5}>
      <Text>
        <DateText value={lastWindow.from} withTime /> to <DateText value={lastWindow.until} withTime />
      </Text>
      <Text type="supporting">Recorded <DateText value={lastWindow.recordedAt} withTime /></Text>
      {!lastWindow.complete && <Text type="supporting">{collectionFailureMessage(lastWindow.reason ?? "")}</Text>}
      {checkpoint && <Text type="supporting">Checkpoint <DateText value={checkpoint} withTime /></Text>}
    </VStack>
  );
}

function HealthCell({ repository }: { repository: Repository }) {
  return repository.health
    ? <HealthText health={repository.health} />
    : <Text type="supporting">Not selected</Text>;
}

function DecideButton({ repository, onDecide, isFull }: {
  repository: Repository;
  onDecide: (repository: Repository) => void;
  isFull?: boolean;
}) {
  const decided = repository.decision !== null;
  return (
    <Button
      label={decided ? "Change decision" : "Decide"}
      aria-label={`${decided ? "Change decision for" : "Decide"} ${repository.fullName}`}
      variant="ghost"
      size="sm"
      width={isFull ? "100%" : undefined}
      onClick={() => onDecide(repository)}
    />
  );
}

/** Every repository the installation reached: its decision, coverage, last window and health, each its own fact. */
export function RepositoryTable({ repositories, onDecide }: {
  repositories: Repository[];
  onDecide: (repository: Repository) => void;
}) {
  const isNarrow = useIsNarrow();
  const columns: TableColumn<Repository>[] = isNarrow
    ? [{
      key: "repository",
      header: "Repository",
      width: proportional(1),
      renderCell: (repository) => (
        <VStack gap={2}>
          <RepositoryName repository={repository} />
          <DecisionCell repository={repository} />
          <CoverageCell repository={repository} />
          <WindowCell repository={repository} />
          <HealthCell repository={repository} />
          <DecideButton repository={repository} onDecide={onDecide} isFull />
        </VStack>
      ),
    }]
    : [
      { key: "repository", header: "Repository", width: proportional(1.3, { minWidth: 180 }),
        renderCell: (repository) => <RepositoryName repository={repository} /> },
      { key: "decision", header: "Decision", width: proportional(1.3, { minWidth: 180 }),
        renderCell: (repository) => <DecisionCell repository={repository} /> },
      { key: "coverage", header: "Coverage", width: pixel(168),
        renderCell: (repository) => <CoverageCell repository={repository} /> },
      { key: "window", header: "Last window", width: proportional(1.4, { minWidth: 200 }),
        renderCell: (repository) => <WindowCell repository={repository} /> },
      { key: "health", header: "Health", width: pixel(176),
        renderCell: (repository) => <HealthCell repository={repository} /> },
      { key: "actions", header: "Actions", width: pixel(148), align: "end",
        renderCell: (repository) => <DecideButton repository={repository} onDecide={onDecide} /> },
    ];
  return (
    <VStack isScrollable maxWidth="100%">
      <Table aria-label="Repositories" data={repositories} idKey="repositoryId" density="compact" dividers="rows"
        hasHover verticalAlign="middle" columns={columns} />
    </VStack>
  );
}

function ChangeCell({ item }: { item: NotCovered }) {
  return (
    <LifecycleText kind="repository_change" state={item.change}
      detail={item.previousName ? <>was <Code size="inherit">{item.previousName}</Code></> : undefined} />
  );
}

/** What is not covered, each with the action that settles it. */
export function NotCoveredTable({ items, onDecide }: {
  items: NotCovered[];
  onDecide: (item: NotCovered) => void;
}) {
  const isNarrow = useIsNarrow();
  const decide = (item: NotCovered, isFull?: boolean) => (
    <Button label="Decide" aria-label={`Decide ${item.fullName}`} variant="ghost" size="sm"
      width={isFull ? "100%" : undefined} onClick={() => onDecide(item)} />
  );
  const name = (item: NotCovered) => <Text><Code size="inherit">{item.fullName}</Code></Text>;
  const columns: TableColumn<NotCovered>[] = isNarrow
    ? [{
      key: "repository",
      header: "Repository",
      width: proportional(1),
      renderCell: (item) => (
        <VStack gap={2}>
          {name(item)}
          <ChangeCell item={item} />
          {decide(item, true)}
        </VStack>
      ),
    }]
    : [
      { key: "repository", header: "Repository", width: proportional(1, { minWidth: 180 }), renderCell: name },
      { key: "change", header: "What changed", width: proportional(1.4, { minWidth: 200 }),
        renderCell: (item) => <ChangeCell item={item} /> },
      { key: "actions", header: "Actions", width: pixel(148), align: "end", renderCell: (item) => decide(item) },
    ];
  return (
    <VStack isScrollable maxWidth="100%">
      <Table aria-label="Not covered repositories" data={items} idKey="repositoryId" density="compact"
        dividers="rows" hasHover verticalAlign="middle" columns={columns} />
    </VStack>
  );
}
