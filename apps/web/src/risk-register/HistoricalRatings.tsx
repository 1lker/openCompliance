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
import { formatDate as localizedDate } from "../i18n";
import { formatDate } from "../ui/format";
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
  const { t, i18n } = useTranslation();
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
  const title = t("riskHistory.ratings", {
    date: i18n.language === "tr"
      ? localizedDate(new Date(asOf), { timeZone: "UTC", day: "numeric", month: "short", year: "numeric" })
      : formatDate(asOf),
  });
  function pair(likelihood: number | null, impact: number | null) {
    return likelihood === null && impact === null ? t("riskHistory.unrated") : `${likelihood ?? "–"} × ${impact ?? "–"}`;
  }
  const inherent = (row: Rating) => pair(row.likelihoodScore, row.impactScore);
  const residual = (row: Rating) => pair(row.residualLikelihoodScore, row.residualImpactScore);
  const revision = (row: Rating) => t("riskHistory.revision", { number: row.revision });
  const status = (row: Rating) => row.closed
    ? <LifecycleText kind="remediation" state="closed" />
    : <LifecycleText kind="record" state="active" />;
  return (
    <Page type="register" overlays={choosing && (
      <RatingsDateDialog asOf={asOf} onClose={() => setChoosing(false)}
        onPick={(day) => { setChoosing(false); onPick(day); }} />
    )}>
      <PageHeaderActions>
        <Button variant="secondary" label={t("riskHistory.current")} onClick={onExit} />
      </PageHeaderActions>
      <Region title={title} meta={t("riskHistory.axes")}
        actions={<Button variant="secondary" label={t("riskHistory.change")} onClick={() => setChoosing(true)} />}>
        {withdrawn || query.isError ? (
          <PageFailure title={t("riskHistory.failed")} kind={withdrawn ? "denied" : "load"}
            onRetry={withdrawn ? undefined : () => void query.refetch()} isRetrying={query.isFetching} />
        ) : !query.data ? <RegionSkeleton label={title} rows={4} /> : (
          <>
            {query.data.ratings.length ? (
              <RegisterTable<Rating> aria-label={title} data={query.data.ratings} idKey="id" hasHover={false}
                columns={[
                  { key: "title", header: t("riskHistory.risk"), width: proportional(4),
                    renderCell: (row) => <RowSummary title={row.title} meta={revision(row)} /> },
                  { key: "inherent", header: t("riskHistory.inherent"), width: proportional(1),
                    renderCell: (row) => <Text hasTabularNumbers>{inherent(row)}</Text> },
                  { key: "residual", header: t("riskHistory.residual"), width: proportional(1.5),
                    renderCell: (row) => <Text hasTabularNumbers>{residual(row)}</Text> },
                  { key: "status", header: t("riskHistory.status"), width: proportional(1), renderCell: status },
                ]}
                narrowColumns={[{
                  key: "title", header: t("riskHistory.risk"), width: proportional(1, { minWidth: 0 }),
                  renderCell: (row) => (
                    <TightStack>
                      <RowSummary title={row.title} status={status(row)} />
                      <InlineFacts items={[
                        `${t("riskHistory.inherent")} ${inherent(row)}`,
                        `${t("riskHistory.residual")} ${residual(row)}`,
                        revision(row),
                      ]} />
                    </TightStack>
                  ),
                }]} />
            ) : <EmptyState placement="region" variant="first-use" headingLevel={3}>
              {t("riskHistory.empty")}
            </EmptyState>}
            <RecordPages label={t("riskHistory.pages")} page={trail.length} hasMore={query.data.nextBefore !== null}
              isDisabled={query.isFetching} onChange={(page) => setTrail(page < trail.length
                ? trail.slice(0, page) : [...trail, query.data.nextBefore])} />
          </>
        )}
      </Region>
    </Page>
  );
}
