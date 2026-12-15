import type { Overview } from "../../api";
import { EmptyState, Page } from "../../ui/layout";
import WorkspaceOverview, { OVERVIEW_DESCRIPTION } from "../../WorkspaceOverview";

/** The recorded-checks overview, shown wherever a view has nothing more specific to show. */
export default function OverviewFallback({ overview }: { overview: Overview | undefined }) {
  return (
    <Page type="overview" description={OVERVIEW_DESCRIPTION}>
      {overview && overview.total > 0 ? (
        <WorkspaceOverview overview={overview} />
      ) : (
        <EmptyState
      headingLevel={2} variant="first-use" hint="Recorded check results will appear here.">No checks yet</EmptyState>
      )}
    </Page>
  );
}
