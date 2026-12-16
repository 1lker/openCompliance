import { formatInlineCount, formatInlineDate } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { proportional } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import type { components } from "../generated/schema";
<<<<<<< HEAD
import { formatDate } from "../ui/format";
=======
>>>>>>> refs/pr/main
import { isProgramRecordId } from "../program-scope/transport";
import { isPositiveSafeInteger, isRecord, isTrimmedText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { EmptyState, InlineFacts, Page, RecordPages, Region, RegisterTable, RowSummary, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PageHeaderActions } from "../ui/PageHeader";
import { PageFailure } from "../ui/states/PageFailure";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { riskRegisterKeys } from "./queries";
import { isRiskScore } from "./transport";

type Rating = components["schemas"]["HistoricalRating"];

function isRating(row: unknown): row is Rating {
  return isRecord(row) && isProgramRecordId(row.id) && isTrimmedText(row.title, TITLE_MAX)
    && isPositiveSafeInteger(row.revision) && typeof row.closed === "boolean"
    && [row.likelihoodScore, row.impactScore, row.residualLikelihoodScore, row.residualImpactScore]
      .every((score) => score === null || isRiskScore(score));
}

async function readRatings(access: WorkspaceAccess, asOf: string, before: string | null, signal: AbortSignal) {
  const params = new URLSearchParams({ asOf });
  if (before) params.set("before", before);
  const { payload, status } = await requestControlResponse(`/api/program/risks/ratings?${params}`, access, { signal });
  const { ratings, nextBefore } = payload;
  if (status !== 200 || payload.asOf !== asOf || !Array.isArray(ratings) || ratings.length > REGISTER_PAGE_SIZE
    || !ratings.every(isRating) || (nextBefore !== null && (!isProgramRecordId(nextBefore) || nextBefore !== ratings.at(-1)?.id))) {
    throw new ControlScopeError();
  }
  let upperBound = before;
  for (const row of ratings) {
    if (upperBound && BigInt(row.id) >= BigInt(upperBound)) throw new ControlScopeError();
    upperBound = row.id;
  }
  return { ratings, nextBefore };
}

export function RatingsDateDialog({ asOf, onPick, onClose }: {
  asOf?: string;
  onPick: (day: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const today = new Date().toISOString().slice(0, 10);
  const [day, setDay] = useState(asOf ?? today);
  const valid = isControlDate(day) && day <= today;
  return (
    <FormDialog title={t("riskHistory.past")} submitLabel={t("riskHistory.show")} cancelLabel={t("riskHistory.cancel")}
      isDirty={false} onClose={onClose} isSubmitDisabled={!valid} onSubmit={() => { if (valid) onPick(day); }}>
      <DateField label={t("riskHistory.date")} value={toDateValue(day)} onChange={(value) => setDay(value ?? "")}
        status={valid ? undefined : { type: "error", message: t("riskHistory.future") }} />
    </FormDialog>
  );
}

export function HistoricalRatings({ access, asOf, onPick, onExit, onWithdraw }: {
  access: WorkspaceAccess;
  asOf: string;
  onPick: (day: string) => void;
  onExit: () => void;
  onWithdraw: () => void;
}) {
<<<<<<< HEAD
  const { t } = useTranslation();
=======
  const { t } = useTranslation("policies-risks-checks");
>>>>>>> refs/pr/main
  const [choosing, setChoosing] = useState(false);
  const [trail, setTrail] = useState<(string | null)[]>([null]);
  const before = trail.at(-1) ?? null;
  const family = [...riskRegisterKeys.all(access), "ratings"];
  const queryKey = [...family, asOf, before];
  const { withdrawn } = useScopeWithdrawal({ queryKey, family, onWithdraw });
  const query = useQuery({
    queryKey,
    enabled: !withdrawn,
    queryFn: ({ signal }) => readRatings(access, asOf, before, withRequestTimeout(signal)),
  });
<<<<<<< HEAD
  const title = t("riskHistory.ratings", { date: formatDate(asOf) });
=======
  const title = t("translation:riskHistory.ratings", { date: formatInlineDate(asOf) });
>>>>>>> refs/pr/main
  function pair(likelihood: number | null, impact: number | null) {
    if (likelihood === null && impact === null) return t("translation:riskHistory.unrated");
    return t("risks.ratingPair", {
      likelihood: likelihood === null ? "–" : formatInlineCount(likelihood),
      impact: impact === null ? "–" : formatInlineCount(impact),
    });
  }
  const inherent = (row: Rating) => pair(row.likelihoodScore, row.impactScore);
  const residual = (row: Rating) => pair(row.residualLikelihoodScore, row.residualImpactScore);
  const revision = (row: Rating) => t("translation:riskHistory.revision", { number: formatInlineCount(row.revision) });
  const status = (row: Rating) => row.closed
    ? <LifecycleText kind="remediation" state="closed" />
    : <LifecycleText kind="record" state="active" />;
  return (
    <Page type="register" overlays={choosing && (
      <RatingsDateDialog asOf={asOf} onClose={() => setChoosing(false)}
        onPick={(day) => { setChoosing(false); onPick(day); }} />
    )}>
      <PageHeaderActions>
        <Button variant="secondary" label={t("translation:riskHistory.current")} onClick={onExit} />
      </PageHeaderActions>
      <Region title={title} meta={t("translation:riskHistory.axes")}
        actions={<Button variant="secondary" label={t("translation:riskHistory.change")} onClick={() => setChoosing(true)} />}>
        {withdrawn || query.isError ? (
          <PageFailure title={t("translation:riskHistory.failed")} kind={withdrawn ? "denied" : "load"}
            onRetry={withdrawn ? undefined : () => void query.refetch()} isRetrying={query.isFetching} />
        ) : !query.data ? <RegionSkeleton label={title} rows={4} /> : (
          <>
            {query.data.ratings.length ? (
              <RegisterTable<Rating> aria-label={title} data={query.data.ratings} idKey="id" hasHover={false}
                columns={[
                  { key: "title", header: t("translation:riskHistory.risk"), width: proportional(4),
                    renderCell: (row) => <RowSummary title={row.title} meta={revision(row)} /> },
                  { key: "inherent", header: t("translation:riskHistory.inherent"), width: proportional(1),
                    renderCell: (row) => <Text hasTabularNumbers>{inherent(row)}</Text> },
                  { key: "residual", header: t("translation:riskHistory.residual"), width: proportional(1.5),
                    renderCell: (row) => <Text hasTabularNumbers>{residual(row)}</Text> },
                  { key: "status", header: t("translation:riskHistory.status"), width: proportional(1), renderCell: status },
                ]}
                narrowColumns={[{
                  key: "title", header: t("translation:riskHistory.risk"), width: proportional(1, { minWidth: 0 }),
                  renderCell: (row) => (
                    <TightStack>
                      <RowSummary title={row.title} status={status(row)} />
                      <InlineFacts items={[
                        t("risks.inherentHistory", { rating: inherent(row) }),
                        t("risks.residualHistory", { rating: residual(row) }),
                        revision(row),
                      ]} />
                    </TightStack>
                  ),
                }]} />
            ) : <EmptyState placement="region" variant="first-use" headingLevel={3}>
              {t("translation:riskHistory.empty")}
            </EmptyState>}
            <RecordPages label={t("translation:riskHistory.pages")} page={trail.length} hasMore={query.data.nextBefore !== null}
              isDisabled={query.isFetching} onChange={(page) => setTrail(page < trail.length
                ? trail.slice(0, page) : [...trail, query.data.nextBefore])} />
          </>
        )}
      </Region>
    </Page>
  );
}
