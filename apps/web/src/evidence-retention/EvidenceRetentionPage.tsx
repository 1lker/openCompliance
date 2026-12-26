import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useLayoutEffect, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { apiErrorCode, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { useActionToast } from "../ui/feedback";
import { FilterBar, FilterSelector, Page, PageFailure, TabPanel } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ReasonDialog } from "../ui/overlay/Dialogs";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { CountToolbarSkeleton, PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { canRunRetentionScope, EVIDENCE_RETENTION_CLASSES } from "./classScope";
import { ConfigureRetentionDrawer } from "./ConfigureRetentionDrawer";
import { LegalHoldsTab } from "./LegalHoldsTab";
import { PlaceLegalHoldDrawer } from "./PlaceLegalHoldDrawer";
import {
  useRetentionOverview,
  useRetentionPreview,
  useRetentionScopeGuard,
  useRunRetentionMutation,
} from "./queries";
import { RetentionPreviewTab } from "./RetentionPreviewTab";
import { RetentionRulesTab } from "./RetentionRulesTab";
import { formatTombstonePeekParam, parseTombstonePeekParam } from "./TombstonePeek";
import { TombstonesTab } from "./TombstonesTab";
import { isRetentionScopeFailure, retentionErrorKey } from "./transport";
import {
  isEvidenceRetentionClass,
  RETENTION_REASON_MAX,
  type EvidenceRetentionClass,
  type LegalHoldStatusFilter,
  type RetentionSubject,
  type RetentionTab,
} from "./types";
import { PageUnavailable } from "../routes/ViewUnavailable";

const RETENTION_TABS: readonly RetentionTab[] = ["rules", "preview", "holds", "tombstones"];
const HOLD_STATUSES: readonly LegalHoldStatusFilter[] = ["active", "released", "all"];

type RetentionRouteState = {
  tab: RetentionTab;
  evidenceClass: EvidenceRetentionClass | "all";
  status: LegalHoldStatusFilter;
  peekId: string | null;
};

function parseRetentionRoute(search: string): RetentionRouteState {
  const params = new URLSearchParams(search);
  const rawTab = params.get("tab");
  const tab: RetentionTab = RETENTION_TABS.includes(rawTab as RetentionTab)
    ? (rawTab as RetentionTab)
    : "rules";
  const rawClass = params.get("evidenceClass");
  const evidenceClass: EvidenceRetentionClass | "all" = isEvidenceRetentionClass(rawClass)
    ? rawClass
    : "all";
  const rawStatus = params.get("status");
  const status: LegalHoldStatusFilter = HOLD_STATUSES.includes(rawStatus as LegalHoldStatusFilter)
    ? (rawStatus as LegalHoldStatusFilter)
    : "active";
  const peekId = tab === "tombstones" ? parseTombstonePeekParam(params.get("peek")) : null;
  return { tab, evidenceClass, status, peekId };
}

function buildRetentionSearch(route: RetentionRouteState): string {
  const params = new URLSearchParams({ view: "evidence-retention" });
  if (route.tab !== "rules") params.set("tab", route.tab);
  if (route.evidenceClass !== "all") params.set("evidenceClass", route.evidenceClass);
  if (route.tab === "holds" && route.status !== "active") params.set("status", route.status);
  if (route.tab === "tombstones" && route.peekId) {
    params.set("peek", formatTombstonePeekParam(route.peekId));
  }
  return `?${params.toString()}`;
}

/**
 * Evidence retention register (`/evidence-retention`): built on `<Page type="register">`
 * (`table-filter` template) with URL-synced tabs (`rules`, `preview`, `holds`, `tombstones`).
 */
export default function EvidenceRetentionPage({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const toast = useActionToast();
  const tabIdPrefix = useId();
  const route = useMemo(() => parseRetentionRoute(search), [search]);
  const { unavailable: scopeUnavailable, rejectScope, withdraw } = useRetentionScopeGuard(access, onAccessChange);

  const overviewQuery = useRetentionOverview(access, !scopeUnavailable);
  const previewQuery = useRetentionPreview(access, route.evidenceClass, route.tab === "preview" && !scopeUnavailable);
  const runMutation = useRunRetentionMutation(access);

  const [configuringRule, setConfiguringRule] = useState<RetentionSubject | null>(null);
  const [placeHoldOpen, setPlaceHoldOpen] = useState(false);
  const [runDialogOpen, setRunDialogOpen] = useState(false);
  const [runReason, setRunReason] = useState("");
  const [runError, setRunError] = useState("");
  const [holdsCount, setHoldsCount] = useState<string | undefined>(undefined);
  const [deletionsCount, setDeletionsCount] = useState<string | undefined>(undefined);
  const { getRequestId: getRunRequestId, rotateRequestId: rotateRunRequestId } = useStableRequestId(
    JSON.stringify([route.evidenceClass, runReason.trim()]),
  );
  const savedHoldScopeKey = JSON.stringify([route.tab, route.status, route.evidenceClass]);
  const savedHold = useRecentlySavedRow(savedHoldScopeKey);

  const scopeError = isRetentionScopeFailure(overviewQuery.error)
    ? overviewQuery.error
    : isRetentionScopeFailure(previewQuery.error)
      ? previewQuery.error
      : null;

  useLayoutEffect(() => {
    if (scopeError) rejectScope(scopeError);
  }, [scopeError, rejectScope]);

  const handleChildAccessChange = useCallback(
    (error?: ApiError) => {
      if (error && onAccessChange) {
        refuseUnlessDeferred(onAccessChange, error, withdraw);
        return;
      }
      withdraw();
      onAccessChange?.(error);
    },
    [onAccessChange, withdraw],
  );

  const updateRoute = useCallback(
    (
      patch: Partial<RetentionRouteState>,
      options?: { replace?: boolean; unwindPeek?: boolean },
    ) => {
      const nextTab = patch.tab ?? route.tab;
      const nextEvidenceClass = patch.evidenceClass ?? route.evidenceClass;
      const nextStatus = patch.status ?? route.status;
      const nextPeekId = patch.peekId !== undefined
        ? (nextTab === "tombstones" ? patch.peekId : null)
        : (nextTab === "tombstones" && nextTab === route.tab && nextEvidenceClass === route.evidenceClass
          ? route.peekId
          : null);
      const next: RetentionRouteState = {
        tab: nextTab,
        evidenceClass: nextEvidenceClass,
        status: nextStatus,
        peekId: nextPeekId,
      };
      onNavigateSearch(buildRetentionSearch(next), {
        replace: options?.replace ?? true,
        unwindPeek: options?.unwindPeek,
        settled: true,
      });
    },
    [onNavigateSearch, route.evidenceClass, route.peekId, route.status, route.tab],
  );

  const overview = overviewQuery.data;
  const preview = previewQuery.data;
  const canConfigureRetention = overview?.canConfigureRetention ?? false;
  const canManageLegalHolds = overview?.canManageLegalHolds ?? false;

  function openRunDialog() {
    rotateRunRequestId();
    setRunReason("");
    setRunError("");
    setRunDialogOpen(true);
  }

  function closeRunDialog() {
    if (runMutation.isPending) return;
    setRunDialogOpen(false);
    setRunReason("");
    setRunError("");
  }

  const runReasonError = codePointLength(runReason.trim()) > RETENTION_REASON_MAX
    ? t("retention.error.limit", { limit: formatNumber(RETENTION_REASON_MAX) })
    : undefined;

  function submitRunRetention() {
    if (runReasonError) return;
    setRunError("");
    runMutation.mutate(
      {
        requestId: getRunRequestId("ret-run"),
        evidenceClass: route.evidenceClass,
        reason: runReason.trim() || null,
      },
      {
        onSuccess: (result) => {
          rotateRunRequestId();
          const completed = t("retention.page.completed", {
            deleted: formatNumber(result.deletedCount), held: formatNumber(result.heldCount),
          });
          const isPutOff = Array.isArray(result.run.summary.putOffClasses) && result.run.summary.putOffClasses.length > 0;
          toast.done(isPutOff ? `${completed} ${t("retention.page.putOff")}` : completed);
          setRunDialogOpen(false);
          setRunReason("");
          setRunError("");
        },
        onError: (failure) => {
          if (rejectScope(failure)) {
            setRunDialogOpen(false);
            setRunReason("");
            setRunError("");
            return;
          }
          if (apiErrorCode(failure) === "request_id_reused") {
            rotateRunRequestId();
          }
          setRunError(retentionErrorKey(failure, "retention.page.failed"));
        },
      },
    );
  }

  const unavailable = scopeUnavailable || scopeError !== null;
  if (unavailable) {
    return (
      <Page
        type="register"
        title={t("retention.title")}
      >
        <PageUnavailable />
      </Page>
    );
  }

  const canRunActiveScope = canRunRetentionScope(access, canConfigureRetention, route.evidenceClass);
  const primaryAction = route.tab === "holds" && canManageLegalHolds ? (
    <Button
      label={t("retention.placeHold")}
      variant="primary"
      onClick={(event) => {
        event.currentTarget.focus();
        setPlaceHoldOpen(true);
      }}
    />
  ) : route.tab === "preview" && canRunActiveScope && (preview?.eligibleCount ?? 0) > 0 ? (
    <Button
      label={t("retention.page.run")}
      variant="primary"
      onClick={(event) => {
        event.currentTarget.focus();
        openRunDialog();
      }}
    />
  ) : undefined;

  const panelId = `${tabIdPrefix}-panel`;
  const activeTabId = `${tabIdPrefix}-tab-${route.tab}`;

  const tabCount = (count: number | undefined) => count === undefined
    ? undefined
    : <Text type="supporting" hasTabularNumbers>{formatNumber(count)}</Text>;

  const tabs = (
    <TabList
      role="tablist"
      value={route.tab}
      onChange={(value) => updateRoute({ tab: value as RetentionTab })}
      aria-label={t("retention.page.sections")}
    >
      <Tab id={`${tabIdPrefix}-tab-rules`} value="rules" label={t("retention.page.rules")} panelId={panelId} />
      <Tab id={`${tabIdPrefix}-tab-preview`} value="preview" label={t("retention.page.preview")} panelId={panelId} />
      <Tab
        id={`${tabIdPrefix}-tab-holds`}
        value="holds"
        label={t("retention.legalHolds")}
        panelId={panelId}
        endContent={tabCount(overview?.activeHoldCount)}
      />
      <Tab
        id={`${tabIdPrefix}-tab-tombstones`}
        value="tombstones"
        label={t("retention.deletionLog")}
        panelId={panelId}
        endContent={tabCount(overview?.tombstoneCount)}
      />
    </TabList>
  );

  const previewFilterCount = preview
    ? t("retention.page.previewCount", {
      eligible: formatNumber(preview.eligibleCount), held: formatNumber(preview.heldCount),
    })
    : undefined;

  const subjects: RetentionSubject[] = overview ? [...overview.rules, overview.cookieConsents, overview.notices] : [];
  const classCount = subjects.length;
  const ruleCount = subjects.filter((rule) => rule.retentionDays !== null).length;
  const rulesFilterCount = overview
    ? t("retention.page.rulesCount", {
      count: classCount, classes: formatNumber(classCount), rules: formatNumber(ruleCount),
    })
    : undefined;

  const classOptions = ["all", ...EVIDENCE_RETENTION_CLASSES].map((value) => ({
    value, label: t(`retention.classes.${value}`),
  }));
  const toolbar = route.tab === "rules" ? (
    overviewQuery.isPending ? <CountToolbarSkeleton /> : undefined
  ) : route.tab === "preview" ? (
    <FilterBar label={t("retention.page.filterPreview")} count={previewFilterCount}>
      <FilterSelector
        label={t("retention.evidenceClass")}
        isLabelHidden
        value={route.evidenceClass}
        defaultValue="all"
        options={classOptions}
        onChange={(value) => updateRoute({ evidenceClass: (value ?? "all") as EvidenceRetentionClass | "all" })}
      />
    </FilterBar>
  ) : route.tab === "holds" ? (
    <FilterBar label={t("retention.page.filterHolds")} count={holdsCount}>
      <FilterSelector
        label={t("retention.page.holdStatus")}
        isLabelHidden
        value={route.status}
        defaultValue="active"
        isViewSwitch
        options={HOLD_STATUSES.map((value) => ({ value, label: t(`retention.holdStatus.${value}`) }))}
        onChange={(value) => updateRoute({ status: (value ?? "active") as LegalHoldStatusFilter })}
      />
      <FilterSelector
        label={t("retention.evidenceClass")}
        isLabelHidden
        value={route.evidenceClass}
        defaultValue="all"
        options={classOptions}
        onChange={(value) => updateRoute({ evidenceClass: (value ?? "all") as EvidenceRetentionClass | "all" })}
      />
    </FilterBar>
  ) : route.tab === "tombstones" ? (
    <FilterBar label={t("retention.page.filterDeletions")} count={deletionsCount}>
      <FilterSelector
        label={t("retention.evidenceClass")}
        isLabelHidden
        value={route.evidenceClass}
        defaultValue="all"
        options={classOptions}
        onChange={(value) => updateRoute({ evidenceClass: (value ?? "all") as EvidenceRetentionClass | "all" })}
      />
    </FilterBar>
  ) : undefined;

  const runScopeText = route.evidenceClass === "all"
    ? t("retention.page.allConfigured")
    : t(`retention.classes.${route.evidenceClass}`).toLowerCase();
  const eligibleCount = preview?.eligibleCount ?? 0;
  const heldCount = preview?.heldCount ?? 0;

  const overlays = (
    <>
      <ConfigureRetentionDrawer
        open={configuringRule !== null}
        rule={configuringRule}
        access={access}
        onClose={() => setConfiguringRule(null)}
        onAccessChange={handleChildAccessChange}
      />

      <PlaceLegalHoldDrawer
        open={placeHoldOpen}
        onClose={() => setPlaceHoldOpen(false)}
        access={access}
        defaultEvidenceClass={route.evidenceClass === "all" ? undefined : route.evidenceClass}
        onPlaced={(holdId) => savedHold.markSaved(holdId)}
        onAccessChange={handleChildAccessChange}
      />

      <ReasonDialog
        cancelLabel={t("cancel")}
        isOpen={runDialogOpen}
        onClose={closeRunDialog}
        title={t("retention.page.question")}
        consequence={t("retention.page.consequence", {
          count: eligibleCount,
          eligible: formatNumber(eligibleCount),
          scope: runScopeText,
          skipped: t("retention.page.skipped", { count: heldCount, value: formatNumber(heldCount) }),
        })}
        reasonLabel={t("retention.reason")}
        reasonPlaceholder={t("retention.page.note")}
        reasonValue={runReason}
        onReasonChange={(value) => {
          setRunReason(value);
          if (runError) setRunError("");
        }}
        reasonError={runReasonError}
        isReasonOptional
        actionLabel={t("retention.page.run")}
        actionVariant="destructive"
        isSubmitting={runMutation.isPending}
        error={runError ? t(runError) : undefined}
        onSubmit={submitRunRetention}
      />
    </>
  );

  const notice = overviewQuery.isError ? (
    <PageFailure
      kind={overview ? "refresh" : "load"}
      announcement="alert"
      headingLevel={2}
      title={t("retention.page.unavailable")}
      description={overview ? t("retention.page.lastSummary") : t("retention.page.retry")}
      onRetry={() => void overviewQuery.refetch()}
    />
  ) : overview?.auditFigureNotStored ? (
    <Banner status="warning" title={t("retention.page.putOff")} description={t("retention.page.putOffWhy")} />
  ) : undefined;

  return (
    <Page
      type="register"
      title={t("retention.title")}
      primaryAction={primaryAction}
      tabs={tabs}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
    >
      <TabPanel id={panelId} aria-labelledby={activeTabId}>
        {route.tab === "rules" && (
          overviewQuery.isPending && !overview ? (
            <PageSkeleton kind="register" label={t("retention.page.loading")} rows={4} />
          ) : overview ? (
            <RetentionRulesTab
              countText={rulesFilterCount}
              access={access}
              overview={overview}
              isFetching={overviewQuery.isFetching}
              onConfigure={(rule) => setConfiguringRule(rule)}
            />
          ) : null
        )}

        {route.tab === "preview" && (
          <RetentionPreviewTab
            preview={preview}
            isPending={previewQuery.isPending}
            isFetching={previewQuery.isFetching}
            isError={previewQuery.isError}
            onRetry={() => void previewQuery.refetch()}
          />
        )}

        {route.tab === "holds" && (
          <LegalHoldsTab
            access={access}
            status={route.status}
            evidenceClass={route.evidenceClass}
            canManageLegalHolds={canManageLegalHolds}
            recentlySavedRowId={savedHold.recentlySavedRowId}
            onRecentlySavedEnd={savedHold.clearSaved}
            onHoldUpdated={(holdId) => savedHold.markSaved(holdId)}
            onCountChange={setHoldsCount}
            onAccessChange={handleChildAccessChange}
          />
        )}

        {route.tab === "tombstones" && (
          <TombstonesTab
            access={access}
            evidenceClass={route.evidenceClass}
            peekId={route.peekId}
            onCountChange={setDeletionsCount}
            onPeekChange={(nextPeekId, options) => updateRoute({ peekId: nextPeekId }, options)}
            onAccessChange={handleChildAccessChange}
          />
        )}
      </TabPanel>
    </Page>
  );
}
