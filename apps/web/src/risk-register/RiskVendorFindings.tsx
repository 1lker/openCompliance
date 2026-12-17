import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { EmptyState, ListRow, PageFailure, Region, Rows } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { riskRegisterKeys } from "./queries";
import { listRiskVendorFindings } from "./transport";

export default function RiskVendorFindings({ access, riskId }: { access: WorkspaceAccess; riskId: string }) {
  const { t } = useTranslation("policies-risks-checks");
  const query = useQuery({
    queryKey: riskRegisterKeys.vendorFindings(access, riskId),
    queryFn: ({ signal }) => listRiskVendorFindings(access, riskId, signal),
  });
  const findings = query.isError && isScopeFailure(query.error) ? undefined : query.data;
  const title = t("risks.vendorFindings");
  return (
    <Region title={title}>
      {query.isPending && <RegionSkeleton label={t("risks.loadingVendorFindings")} rows={2} />}
      {query.isError && (
        <PageFailure
          kind={findings ? "refresh" : "load"}
          title={t("risks.vendorFindingsFailed")}
          loadedAt={findings ? query.dataUpdatedAt : undefined}
          onRetry={() => void query.refetch()}
          isRetrying={query.isFetching}
        />
      )}
      {findings?.length === 0 && !query.isError && (
        <EmptyState variant="first-use" placement="region">{t("risks.noVendorFindings")}</EmptyState>
      )}
      {findings && findings.length > 0 && (
        <Rows aria-label={title}>
          {findings.map((finding) => (
            <ListRow
              key={finding.id}
              title={finding.title}
              meta={finding.vendorName}
              metaTitle={finding.vendorName}
              date={<DateText value={finding.reviewedOn} />}
              href={workspaceHref("vendors", { vendor: finding.vendorId, review: finding.reviewId })}
              activateHint={t("risks.openVendorReview", { vendor: finding.vendorName })}
            />
          ))}
        </Rows>
      )}
    </Region>
  );
}
