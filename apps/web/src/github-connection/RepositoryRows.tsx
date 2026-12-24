import { useTranslation } from "react-i18next";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { InlineFacts, MachineText } from "../ui/layout";
import type { GroupTone } from "../ui/layout/GroupMark";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { COVERAGE_FORMS } from "../ui/status/CoverageText";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { asSentence, connectorText } from "../connectors/connectorText";
import { summarizeTargets } from "../connectors/targetResults";
import { coverageKinds, healthReason } from "./repositoryState";
import type { NotCovered, Repository } from "./repositories";
import type { RepositoryResults } from "./SettingsTests";
import { collectionFailureMessage } from "./verification";

/** What waits for a decision first, then what was read in part, then the rest, and what nobody collects last. */
function urgency(repository: Repository, change: NotCovered | undefined): number {
  if (change || repository.decision === null) return 0;
  if (repository.decision === "out_of_scope") return 3;
  return repository.coverage === "complete" ? 2 : 1;
}

function tone(repository: Repository, change: NotCovered | undefined): GroupTone {
  if (change || repository.decision === null) return "attention";
  if (repository.decision === "out_of_scope") return "idle";
  if (repository.health === "failing") return "danger";
  return repository.coverage === "complete" ? "good" : "attention";
}

/** The repository's tests by result, in the words of the page's own test rows; or that none ran, or that nobody knows. */
function testCounts({ rows }: RepositoryResults): string[] {
  if (!rows) return [connectorText("providers.github.testResultsNotAvailable")];
  if (rows.every((row) => row.checkedAt === null)) return [connectorText("providers.github.testsNotRunYet")];
  const relevant = rows.filter((row) => !row.isUncounted && row.result !== null);
  const counted = relevant.filter((row) => row.result !== "not_applicable");
  const notApplicable = relevant.length - counted.length;
  const summary = summarizeTargets({ ruleId: "", title: "" }, counted.map((row) => ({ result: row.result!, checkedAt: row.checkedAt, lapsed: row.isLapsed })), counted.length);
  return [
    ...(summary.facts ?? []).filter((fact): fact is string => typeof fact === "string"),
    ...(notApplicable > 0 ? [connectorText("providers.common.notApplicableCount", { v0: notApplicable })] : []),
  ];
}

/** Every repository the installation reaches, once: whether it is collected, why not in full, and what its tests say. */
export default function RepositoryRows({ repositories, notCovered, results, isReadingResults, onDecide, onOpenTests }: {
  repositories: readonly Repository[];
  notCovered: readonly NotCovered[];
  results: readonly RepositoryResults[];
  /** The results are still being read, so a row says nothing about its tests yet. */
  isReadingResults: boolean;
  onDecide: (repositoryId: string) => void;
  onOpenTests: (repositoryId: string) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const changes = new Map(notCovered.map((item) => [item.repositoryId, item]));
  const tests = new Map(results.map((item) => [item.targetId, item]));
  const rows = repositories
    .map((repository) => ({ repository, change: changes.get(repository.repositoryId) }))
    .sort((a, b) => urgency(a.repository, a.change) - urgency(b.repository, b.change));
  return (
    <ProofList label={t("providers.common.repositories")}>
      {rows.map(({ repository, change }) => {
        const { repositoryId, fullName, decision, coverage, lastWindow } = repository;
        const target = tests.get(repositoryId);
        const isWaiting = change !== undefined || decision === null;
        const why = decision === "out_of_scope" ? repository.reason
          : decision === "selected" && lastWindow && !lastWindow.complete ? collectionFailureMessage(lastWindow.reason)
            : decision === "selected" ? healthReason(repository.health) : null;
        const renamedFrom = change?.previousName ?? (repository.previousNames.join(", ") || null);
        const facts = [
          decision === "selected" && (repository.scopeEntry?.name ?? (change?.change === "no_scope_entry" ? null : t("providers.github.noScopeEntry"))),
          ...(target && !isReadingResults ? testCounts(target) : []),
          renamedFrom && `${t("providers.common.previously2")} ${renamedFrom}`,
          repository.archived && change?.change !== "archived" && t("providers.github.archivedOnGitHub"),
          !repository.accessible && change?.change !== "no_longer_accessible" && t("providers.github.noLongerListedByGitHub"),
        ].filter(Boolean);
        const state = change ? lifecycleEntry("repository_change", change.change).label
          : decision === null ? lifecycleEntry("repository", "undecided").label
            : decision === "out_of_scope" ? lifecycleEntry("repository", "out_of_scope").label
              : coverage && COVERAGE_FORMS[coverageKinds[coverage]].label;
        const canOpenTests = Boolean(target?.rows?.length);
        return (
          <ProofRow
            key={repositoryId}
            tone={tone(repository, change)}
            title={<MachineText type="inherit" color="inherit">{fullName}</MachineText>}
            onOpen={canOpenTests ? () => onOpenTests(repositoryId) : () => onDecide(repositoryId)}
            openHint={canOpenTests ? t("providers.github.viewTests") : undefined}
            detail={(facts.length > 0 || why) && (
              <>
                {facts.length > 0 && <InlineFacts items={facts} />}
                {why && <InlineFacts items={[asSentence(why)]} />}
              </>
            )}
            state={state}
            action={isWaiting ? { label: t("providers.github.decide"), onClick: () => onDecide(repositoryId) } : undefined}
            menu={!isWaiting || canOpenTests ? (
              <MoreMenu
                label={connectorText("providers.common.actionsFor", { v0: fullName })}
                items={[
                  ...(canOpenTests ? [{ label: t("providers.github.viewTests"), onClick: () => onOpenTests(repositoryId) }] : []),
                  ...(isWaiting ? [] : [{ label: t("providers.common.changeDecision"), onClick: () => onDecide(repositoryId) }]),
                ]}
              />
            ) : undefined}
          />
        );
      })}
    </ProofList>
  );
}
