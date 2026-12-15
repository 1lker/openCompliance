import { Button } from "@astryxdesign/core/Button";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { HealthText } from "../connectors/ConnectorTable";
import type { ConnectorHealth } from "../connectors/transport";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Actions, InlineRow, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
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
    <TightStack>
      <MachineText>{repository.fullName}</MachineText>
      {repository.previousNames.length > 0 && (
        <Text type="supporting">Previously <MachineText as="span" type="supporting">{repository.previousNames.join(", ")}</MachineText></Text>
      )}
      {repository.archived && <Text type="supporting">Archived on GitHub</Text>}
      {!repository.accessible && <Text type="supporting">No longer listed by GitHub</Text>}
    </TightStack>
  );
}

function DecisionCell({ repository }: { repository: Repository }) {
  const { decision, scopeEntry, reason, decidedBy, decidedAt, decidedAtUpgrade } = repository;
  return (
    <TightStack>
      <LifecycleText kind="repository" state={decision ?? "undecided"}
        detail={scopeEntry?.name ?? (decision === "selected" ? "No scope entry" : undefined)} />
      {decision === "out_of_scope" && reason && <Text type="supporting">{reason}</Text>}
      {decidedBy ? (
        <Text type="supporting">
          By <bdi>{personInSentence(decidedBy)}</bdi>{decidedAt && <>, <DateText value={decidedAt} /></>}
        </Text>
      ) : decidedAtUpgrade && <Text type="supporting">Selected when this server upgraded</Text>}
    </TightStack>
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
    <TightStack>
      <Text>
        <DateText value={lastWindow.from} withTime /> to <DateText value={lastWindow.until} withTime />
      </Text>
      <Text type="supporting">Recorded <DateText value={lastWindow.recordedAt} withTime /></Text>
      {!lastWindow.complete && <Text type="supporting">{collectionFailureMessage(lastWindow.reason ?? "")}</Text>}
      {checkpoint && <Text type="supporting">Checkpoint <DateText value={checkpoint} withTime /></Text>}
    </TightStack>
  );
}

/** Concise window and checkpoint summary for the medium (640–1023 px) table layout. */
function CompactWindowSummary({ repository }: { repository: Repository }) {
  const { lastWindow, checkpoint } = repository;
  if (!lastWindow && !checkpoint) return null;
  return (
    <TightStack>
      {lastWindow && (
        <Text type="supporting">
          Window <DateText value={lastWindow.from} withTime /> to <DateText value={lastWindow.until} withTime />
        </Text>
      )}
      {lastWindow && !lastWindow.complete && (
        <Text type="supporting">{collectionFailureMessage(lastWindow.reason ?? "")}</Text>
      )}
      {checkpoint && <Text type="supporting">Checkpoint <DateText value={checkpoint} withTime /></Text>}
    </TightStack>
  );
}

const narrowHealth: Record<ConnectorHealth, { state: ConnectionHealthState; reason?: string }> = {
  unchecked: { state: "configured", reason: "Not checked yet" },
  healthy: { state: "verified" },
  degraded: { state: "degraded", reason: "Degraded: rate limited or partial" },
  failing: { state: "failing", reason: "Failing: access refused or unreachable" },
  disconnected: { state: "not_configured", reason: "Disconnected" },
};

/** Single-line connector health for a stacked narrow (< 640 px) repository row. */
function NarrowHealth({ health }: { health: ConnectorHealth }) {
  const { state, reason } = narrowHealth[health];
  return <ConnectorHealthText state={state} reason={reason} size="supporting" />;
}

function HealthCell({ repository }: { repository: Repository }) {
  return repository.health
    ? <HealthText health={repository.health} />
    : <Text type="supporting">Not selected</Text>;
}

function DecideButton({ repository, onDecide }: {
  repository: Repository;
  onDecide: (repository: Repository) => void;
}) {
  const decided = repository.decision !== null;
  return (
    <Button
      label={decided ? "Change decision" : "Decide"}
      aria-label={`${decided ? "Change decision for" : "Decide"} ${repository.fullName}`}
      variant="ghost"
      onClick={() => onDecide(repository)}
    />
  );
}

/** Every repository the installation reached: its decision, coverage, last window and health, each its own fact. */
export function RepositoryTable({ repositories, onDecide }: {
  repositories: Repository[];
  onDecide: (repository: Repository) => void;
}) {
  const isCompact = useIsCompact();
  const narrowColumns: TableColumn<Repository>[] = [{
    key: "repository",
    header: "Repository",
    width: proportional(1),
    renderCell: (repository) => (
      <TightStack>
        <RepositoryName repository={repository} />
        <InlineRow>
          <LifecycleText kind="repository" state={repository.decision ?? "undecided"}
            detail={repository.scopeEntry?.name ?? (repository.decision === "selected" ? "No scope entry" : undefined)} />
          {repository.coverage && <CoverageText coverage={coverageKinds[repository.coverage]} />}
        </InlineRow>
        {repository.decision === "out_of_scope" && repository.reason ? (
          <Text type="supporting">{repository.reason}</Text>
        ) : repository.health ? (
          <NarrowHealth health={repository.health} />
        ) : null}
        <Actions stretchBelow="narrow">
          <DecideButton repository={repository} onDecide={onDecide} />
        </Actions>
      </TightStack>
    ),
  }];
  const columns: TableColumn<Repository>[] = isCompact
    ? [
      {
        key: "repository",
        header: "Repository",
        width: proportional(1.55),
        renderCell: (repository) => (
          <TightStack>
            <RepositoryName repository={repository} />
            <DecisionCell repository={repository} />
            <CompactWindowSummary repository={repository} />
          </TightStack>
        ),
      },
      {
        key: "coverage",
        header: "Coverage",
        width: proportional(0.75),
        renderCell: (repository) => <CoverageCell repository={repository} />,
      },
      {
        key: "health",
        header: "Health",
        width: proportional(1.05),
        renderCell: (repository) => <HealthCell repository={repository} />,
      },
      {
        key: "actions",
        header: "Actions",
        width: proportional(1.0),
        align: "end",
        renderCell: (repository) => <DecideButton repository={repository} onDecide={onDecide} />,
      },
    ]
    : [
      { key: "repository", header: "Repository", width: proportional(1.3),
        renderCell: (repository) => <RepositoryName repository={repository} /> },
      { key: "decision", header: "Decision", width: proportional(1.3),
        renderCell: (repository) => <DecisionCell repository={repository} /> },
      { key: "coverage", header: "Coverage", width: proportional(0.9),
        renderCell: (repository) => <CoverageCell repository={repository} /> },
      { key: "window", header: "Last window", width: proportional(1.4),
        renderCell: (repository) => <WindowCell repository={repository} /> },
      { key: "health", header: "Health", width: proportional(1),
        renderCell: (repository) => <HealthCell repository={repository} /> },
      { key: "actions", header: "Actions", width: proportional(0.9), align: "end",
        renderCell: (repository) => <DecideButton repository={repository} onDecide={onDecide} /> },
    ];
  return (
    <RegisterTable
      kind="records"
      aria-label="Repositories"
      data={repositories}
      idKey="repositoryId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function ChangeCell({ item }: { item: NotCovered }) {
  return (
    <LifecycleText kind="repository_change" state={item.change}
      detail={item.previousName ? <>was <MachineText as="span" type="supporting" color="secondary">{item.previousName}</MachineText></> : undefined} />
  );
}

/** What is not covered, each with the action that settles it. */
export function NotCoveredTable({ items, onDecide }: {
  items: NotCovered[];
  onDecide: (item: NotCovered) => void;
}) {
  const decide = (item: NotCovered) => (
    <Button label="Decide" aria-label={`Decide ${item.fullName}`} variant="ghost"
      onClick={() => onDecide(item)} />
  );
  const name = (item: NotCovered) => <MachineText>{item.fullName}</MachineText>;
  const narrowColumns: TableColumn<NotCovered>[] = [{
    key: "repository",
    header: "Repository",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        {name(item)}
        <ChangeCell item={item} />
        <Actions stretchBelow="narrow">{decide(item)}</Actions>
      </TightStack>
    ),
  }];
  const columns: TableColumn<NotCovered>[] = [
    { key: "repository", header: "Repository", width: proportional(1.2), renderCell: name },
    { key: "change", header: "What changed", width: proportional(1.5),
      renderCell: (item) => <ChangeCell item={item} /> },
    { key: "actions", header: "Actions", width: proportional(0.7), align: "end", renderCell: (item) => decide(item) },
  ];
  return (
    <RegisterTable
      kind="records"
      aria-label="Not covered repositories"
      data={items}
      idKey="repositoryId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
