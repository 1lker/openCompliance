import type { Overview } from "../../api";
import { useTranslation } from "react-i18next";
import { EmptyState, Page } from "../../ui/layout";
import WorkspaceOverview from "../../WorkspaceOverview";

/** The recorded-checks overview, shown wherever a view has nothing more specific to show. */
export default function OverviewFallback({ overview }: { overview: Overview | undefined }) {
  const { t } = useTranslation("common");
  return (
    <Page type="overview">
      {overview && overview.total > 0 ? (
        <WorkspaceOverview overview={overview} />
      ) : (
        <EmptyState headingLevel={2} variant="first-use" hint={t("overview.noChecksHint")}>
          {t("overview.noChecks")}
        </EmptyState>
      )}
    </Page>
  );
}
