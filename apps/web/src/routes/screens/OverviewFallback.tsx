import { EmptyState } from "@astryxdesign/core/EmptyState";
import type { Overview } from "../../api";
import { PageHeaderDescription } from "../../ui/PageHeader";
import WorkspaceOverview, { OVERVIEW_DESCRIPTION } from "../../WorkspaceOverview";

/** The recorded-checks overview, shown wherever a view has nothing more specific to show. */
export default function OverviewFallback({ overview }: { overview: Overview | undefined }) {
  return (
    <>
      <PageHeaderDescription>{OVERVIEW_DESCRIPTION}</PageHeaderDescription>
      {overview && overview.total > 0 ? (
        <WorkspaceOverview overview={overview} />
      ) : (
        <EmptyState title="No checks yet" description="Recorded check results will appear here." headingLevel={2} />
      )}
    </>
  );
}
