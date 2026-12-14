import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ContentStack, EmptyState, InlineFacts, PageFailure, RegisterTable, RowSummary } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { materialLabels, renewalText } from "./MyTrainingPeek";
import { trainingsQuery } from "./queries";
import { peopleHref, type PeopleRoute } from "./route";
import TrainingPeek from "./TrainingPeek";
import type { Training } from "./transport";

/** Who a training is assigned to, in a few words: `Everyone`, `Engineering, Sales`, `3 people`. */
export function audienceText(training: Training): string {
  const { everyone, groups, people } = training.audience;
  if (everyone) return "Everyone";
  const parts: string[] = groups.map((group) => group.name);
  const [only] = people;
  if (only) parts.push(people.length === 1 ? only.displayName : `${people.length} people`);
  return parts.join(", ") || "Nobody";
}

/** `4 of 6 complete`, counting everyone the training applies to (excluded people are left out). */
export function progressText(training: Training): string {
  const counted = training.counts.assigned - training.counts.excluded;
  return `${training.counts.complete} of ${counted} complete`;
}

function TrainingState({ training }: { training: Training }) {
  const { overdue, complete, assigned, excluded } = training.counts;
  if (overdue > 0) return <StatusMark form="attention" label={`${overdue} overdue`} />;
  if (assigned - excluded > 0 && complete === assigned - excluded) return <StatusMark form="done" label="All complete" />;
  return null;
}

/**
 * The Trainings tab: every active training as one-column list rows (title and its overdue count, then the material,
 * how often it repeats and who it is assigned to, with progress at the end), and the training's peek over the list.
 */
export default function TrainingList({
  access,
  route,
  onNavigate,
  onCreate,
  onScopeError,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onCreate: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const query = useQuery(trainingsQuery(access));
  const trainings = query.data?.trainings ?? [];
  const peekIndex = route.peek ? trainings.findIndex((training) => training.id === route.peek) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });

  const columns: TableColumn<Training>[] = [{
    key: "training",
    header: "Training",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (training) => (
      <RowSummary
        title={(
          <Link
            href={peopleHref({ tab: "trainings", peek: training.id })}
            aria-current={route.peek === training.id ? "true" : undefined}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              open(training.id);
            }}
          >
            <bdi>{training.title}</bdi>
          </Link>
        )}
        status={<TrainingState training={training} />}
        meta={<InlineFacts items={[materialLabels[training.materialKind], renewalText(training.renewalMonths), audienceText(training)]} />}
        date={progressText(training)}
      />
    ),
  }];

  return (
    <ContentStack>
      {query.isPending ? (
        <RegionSkeleton label="Loading trainings" rows={5} />
      ) : query.isError && !query.data ? (
        <PageFailure kind="load" title="Could not load trainings." isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : trainings.length === 0 ? (
        <EmptyState variant="first-use" action={<Button label="New training" variant="secondary" onClick={onCreate} />}>
          Add a training as a link, a video or a file, assign it to everyone or to groups, and each person completes it from My work.
        </EmptyState>
      ) : (
        <>
          {query.isError && (
            <PageFailure kind="refresh" title="Could not refresh trainings." loadedAt={query.dataUpdatedAt || undefined}
              isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
          )}
          <RegisterTable kind="records" aria-label="Trainings" data={trainings} idKey="id" columns={columns} isOneColumnList />
        </>
      )}

      <OverlayPresence value={route.peek}>
        {(trainingId) => (
          <TrainingPeek
            key={trainingId}
            access={access}
            trainingId={trainingId}
            onClose={() => open(null)}
            onPrevious={peekIndex > 0 ? () => open(trainings[peekIndex - 1]?.id ?? null) : undefined}
            onNext={peekIndex >= 0 && peekIndex < trainings.length - 1 ? () => open(trainings[peekIndex + 1]?.id ?? null) : undefined}
            hasNavigation={peekIndex >= 0 && trainings.length > 1}
            onArchived={() => open(null)}
            onScopeError={onScopeError}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}
