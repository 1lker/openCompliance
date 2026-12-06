import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { bounded } from "../program-scope/useScopeRecords";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PageHeaderActions } from "../ui/PageHeader";
import { WorkspacePending } from "../WorkspaceFeedback";
import { riskRegisterKeys } from "./queries";
import RiskForm from "./RiskForm";
import RiskPeek from "./RiskPeek";
import RiskRecordPage from "./RiskRecordPage";
import RiskRegisterTable from "./RiskRegisterTable";
import { buildRiskSearch, parseRiskRoute, type RiskTab } from "./route";
import { readRisk, type Risk } from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";
import { useRiskRegister } from "./useRiskRegister";

/**
 * Tracks browser history indices of `/risk-register` list entries so dismissing a peek opened from the list
 * pops that single peek history entry via `history.back()` instead of pushing or leaving a duplicate list
 * entry (DESIGN.md 1.4). Kept at module scope because `RiskRegisterScreen` unmounts `RiskRegister` while
 * `verifyingNavigation` revalidates the session across same-view search changes.
 */
const listHistoryIndexes = new Set<number>();

function historyIndex(): number | null {
  const state: unknown = window.history.state;
  if (typeof state === "object" && state !== null) {
    const record = state as Record<string, unknown>;
    const index = record.__TSR_index ?? record.index;
    if (typeof index === "number" && Number.isInteger(index)) return index;
  }
  return null;
}

function recordListHistory(isList: boolean) {
  const index = historyIndex();
  if (index === null) return;
  for (const recorded of listHistoryIndexes) {
    if (recorded > index) listHistoryIndexes.delete(recorded);
  }
  if (isList) listHistoryIndexes.add(index);
  else listHistoryIndexes.delete(index);
}

function peekHasListHistoryBehind(): boolean {
  const index = historyIndex();
  return index !== null && listHistoryIndexes.has(index - 1);
}

export default function RiskRegister({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useRiskRegister(access, onAccessChange);
  const { records } = vm;
  const route = useMemo(() => parseRiskRoute(search), [search]);
  const openerId = useRef<string | undefined>(undefined);
  const previouslyOpen = useRef(false);
  const savedHeading = useRef<HTMLDivElement>(null);
  const wasReceipt = useRef(false);
  const closingPeek = useRef(false);
  const formOpen = vm.form !== undefined;
  const receiving = vm.receipt !== undefined;
  const [staleTreatmentPins, setStaleTreatmentPins] = useState<Set<string>>(() => new Set());
  const loading = records.status === "loading";
  const cursor = records.page?.nextBefore ?? null;
  const acceptanceHost: AcceptanceHost = {
    mutationSignal: records.mutationSignal, rejectScope: records.rejectScope, remember: vm.remember, reloadRisk: vm.reloadRisk,
  };

  const activeId = route.riskId ?? route.peekId;
  const listed = activeId ? records.page?.items.find((item) => item.id === activeId) : undefined;
  const needsDetailRead = Boolean(activeId && records.page && !listed && records.status !== "unavailable");
  const detailQuery = useQuery({
    queryKey: riskRegisterKeys.detail(access, activeId ?? ""),
    queryFn: ({ signal }) => readRisk(access, activeId!, bounded(signal)),
    enabled: needsDetailRead,
  });

  const detailError = detailQuery.error;
  const { rejectScope } = records;
  useEffect(() => {
    if (!detailError) return;
    if (detailError instanceof ControlScopeError
      || (detailError instanceof ApiError && (detailError.status === 401 || detailError.status === 403))) {
      rejectScope(detailError);
    }
  }, [detailError, rejectScope]);

  const activeRisk = listed ?? (detailQuery.data?.id === activeId ? detailQuery.data : undefined);
  const detailStatus: "loading" | "ready" | "missing" | "error" = activeRisk
    ? "ready"
    : detailError instanceof ApiError && detailError.status === 404
      ? "missing"
      : detailQuery.isError || (!records.page && records.status === "error")
        ? "error"
        : "loading";

  useLayoutEffect(() => {
    closingPeek.current = false;
    recordListHistory(route.peekId === null && route.riskId === null);
  }, [route]);

  useLayoutEffect(() => {
    let frame: number | undefined;
    if ((previouslyOpen.current && !formOpen && !receiving) || (wasReceipt.current && !receiving)) {
      const targetId = openerId.current;
      if (targetId) {
        const focusOpener = () => document.getElementById(targetId)?.focus();
        focusOpener();
        frame = window.requestAnimationFrame(focusOpener);
      }
    }
    if (!wasReceipt.current && receiving) savedHeading.current?.focus();
    previouslyOpen.current = formOpen;
    wasReceipt.current = receiving;
    return () => { if (frame !== undefined) window.cancelAnimationFrame(frame); };
  }, [formOpen, receiving]);

  function edit(risk: "new" | Risk, id: string) {
    openerId.current = id;
    vm.openForm(risk);
  }

  function closePeek() {
    if (closingPeek.current) return;
    closingPeek.current = true;
    if (peekHasListHistoryBehind()) {
      window.history.back();
    } else {
      onNavigateSearch(buildRiskSearch({}), { replace: true });
    }
  }

  function selectTab(tab: RiskTab) {
    if (!route.riskId) return;
    onNavigateSearch(buildRiskSearch({ riskId: route.riskId, tab }), { replace: true });
  }

  if (records.status === "unavailable") {
    return (
      <EmptyState title="Risk register unavailable" headingLevel={2}
        actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
    );
  }

  if (vm.receipt) {
    const failed = vm.receipt.state === "error";
    return (
      <VStack ref={savedHeading} tabIndex={-1}>
        <Banner status={failed ? "warning" : "info"} role={failed ? "alert" : "status"}
          title={`Risk revision ${vm.receipt.risk.revision} was saved`}
          description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
          endContent={failed ? <Button label="Retry" onClick={vm.retryReceipt} /> : undefined} />
      </VStack>
    );
  }

  const formDrawer = formOpen && (
    <RiskForm
      key={vm.initial ? `${vm.initial.id}:${vm.initial.revision}` : "new"}
      access={access}
      initial={vm.initial}
      busy={vm.busy}
      conflict={vm.conflict}
      error={vm.error}
      onOwnerAccessError={(failure) => records.rejectScope(failure ?? new ControlScopeError())}
      onScopeAccessError={records.rejectScope}
      save={(input) => void vm.save(input)}
      reload={() => void vm.reload()}
      cancel={vm.closeForm}
    />
  );

  if (route.riskId !== null) {
    return (
      <>
        <RiskRecordPage
          access={access}
          risk={activeRisk}
          status={detailStatus}
          tab={route.tab}
          formOpen={formOpen}
          loading={loading}
          staleTreatmentPins={staleTreatmentPins}
          acceptanceHost={acceptanceHost}
          onTab={selectTab}
          onRetry={() => {
            if (!records.page) records.load(null);
            else void detailQuery.refetch();
          }}
          onReassess={(risk, id) => edit(risk, id)}
          onAccessError={records.rejectScope}
          onStaleTreatmentPin={(pin) => setStaleTreatmentPins((previous) => new Set([...previous, pin]))}
          onReloadRisk={vm.reloadRisk}
        />
        {formDrawer}
      </>
    );
  }

  if (!records.page && loading) return <WorkspacePending view="risk-register" />;

  return (
    <VStack gap={4}>
      {records.page && (
        <PageHeaderActions>
          <Button id="add-risk" label="Add risk" variant="primary" isDisabled={loading || formOpen}
            onClick={() => edit("new", "add-risk")} />
        </PageHeaderActions>
      )}
      {records.page?.items.length ? (
        <RiskRegisterTable risks={records.page.items} currentId={route.peekId} />
      ) : records.page && (
        <EmptyState title="No risks yet" headingLevel={2}
          description="Add a risk with its owner, likelihood, impact and how it is treated." />
      )}
      <ScopePageActions label="risks" status={records.status} hasOlder={cursor !== null}
        disabled={formOpen} load={() => void records.load(cursor)} />
      {route.peekId !== null && !formOpen && (
        activeRisk ? (
          <RiskPeek
            risk={activeRisk}
            isOpen
            disabled={loading}
            onClose={closePeek}
            onReassess={(risk) => edit(risk, `peek-reassess-${risk.id}`)}
          />
        ) : (
          <InfoDrawer title="Risk" isOpen onClose={closePeek}>
            {detailStatus === "missing" ? (
              <EmptyState isCompact headingLevel={2} title="Risk not found"
                description="It may not exist in this workspace." />
            ) : detailStatus === "error" ? (
              <Banner status="error" role="alert" title="Could not load this risk."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />} />
            ) : (
              <VStack gap={3} aria-busy="true" aria-label="Loading risk">
                <Skeleton height="var(--spacing-6)" width="60%" />
                <Skeleton height="var(--spacing-10)" width="100%" />
                <Skeleton height="var(--spacing-10)" width="100%" />
              </VStack>
            )}
          </InfoDrawer>
        )
      )}
      {formDrawer}
    </VStack>
  );
}
