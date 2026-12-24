import { Icon } from "@astryxdesign/core/Icon";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { setupChecklistKeys } from "../home/setupChecklist";
import { myWorkKeys } from "../my-work/queries";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useScreenTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Facts, Page } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../ui/PageHeader";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import CadenceDialog from "./CadenceDialog";
import { InternalAuditFormDrawer, RecordFindingDrawer } from "./InternalAuditDrawers";
import InternalAuditRecord from "./InternalAuditRecord";
import InternalAuditsSection from "./InternalAuditsSection";
import {
  AddReviewActionDrawer,
  AddReviewDecisionDrawer,
  EditReviewInputDrawer,
  ManagementReviewFormDrawer,
} from "./ManagementReviewDrawers";
import ManagementReviewRecord from "./ManagementReviewRecord";
import ManagementReviewsSection from "./ManagementReviewsSection";
import NonconformitiesSection from "./NonconformitiesSection";
import {
  EffectivenessReviewDrawer,
  NonconformityFormDrawer,
  seedFromAuditFinding,
  type NonconformitySeed,
} from "./NonconformityDrawers";
import NonconformityRecord from "./NonconformityRecord";
import { cadenceQuery, governanceKeys } from "./queries";
import {
  buildGovernanceSearch,
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
  parseGovernanceRoute,
  type GovernanceRoute,
} from "./route";
import { CadenceDueText, CadenceIntervalText } from "./StatusBadges";
import { readInternalAudit, readManagementReview, readNonconformity } from "./transport";
import type {
  GovernanceSection,
  InternalAuditDetail,
  ManagementReviewDetail,
  ManagementReviewInputKey,
  NonconformityDetail,
  PinnedGovernanceRead,
} from "./types";

export type GovernanceRegisterShellProps = {
  title: string;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  facts?: ReactNode;
  overlays?: ReactNode;
};

type ActiveDrawer =
  | { kind: "cadence" }
  | { kind: "plan-audit" }
  | { kind: "revise-audit"; detail: InternalAuditDetail }
  | { kind: "add-finding"; detail: InternalAuditDetail }
  | { kind: "create-review" }
  | { kind: "edit-review"; detail: ManagementReviewDetail }
  | { kind: "edit-review-input"; detail: ManagementReviewDetail; inputKey: ManagementReviewInputKey }
  | { kind: "add-review-decision"; detail: ManagementReviewDetail }
  | { kind: "add-review-action"; detail: ManagementReviewDetail }
  | { kind: "create-nc"; seed?: NonconformitySeed | null }
  | { kind: "edit-nc"; detail: NonconformityDetail; nextStatus?: "open" | "action_completed" }
  | { kind: "effectiveness"; detail: NonconformityDetail };

/**
 * Internal audits, management reviews, and corrective actions workspace view.
 * Follows DESIGN.md pattern 1 (register list + peek + full record page) and pattern 2 (FormDrawer).
 * Control owners and contributors see only Corrective actions without reading program-management routes.
 */
export default function InternalAuditsView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-review");
  const { t } = useTranslation("incidents-actions-registers");
  const route = useMemo(() => parseGovernanceRoute(search), [search]);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const canReadProgramRecords = access.role === "reviewer" || reachesSection(access, "internalAuditsRegister");
  const canManageProgram = reachesSection(access, "manageGovernance");
  const canUpdateNonconformity = reachesSection(access, "updateNonconformity");
  const canReadCadence = canReadProgramRecords && reachesSection(access, "governanceCadence");
  const [drawer, setDrawer] = useState<ActiveDrawer | null>(null);

  const navigate = (next: Partial<GovernanceRoute>, options?: boolean | NavigateSearchOptions) => {
    const navOptions: NavigateSearchOptions = typeof options === "boolean"
      ? { replace: options, settled: options }
      : (options ?? {});
    onNavigateSearch(buildGovernanceSearch({ ...route, ...next }), navOptions);
  };

  const pinnedRead = useMemo<PinnedGovernanceRead | undefined>(
    () => (route.revision !== null || route.engagementId !== null
      ? {
          ...(route.revision !== null ? { revision: route.revision } : {}),
          ...(route.engagementId ? { engagementId: route.engagementId } : {}),
        }
      : undefined),
    [route.revision, route.engagementId],
  );

  // Only program managers read GET /api/governance/cadence; reviewers and assigned-only contributors never call it.
  const listHref = governanceHref({ ...route, auditId: null, reviewId: null, nonconformityId: null, peek: null, createKind: null });
  const isListView = !route.auditId && !route.reviewId && !route.nonconformityId;
  const effectiveSection: GovernanceSection = canReadProgramRecords ? route.section : "corrective-actions";
  const pageTitle = effectiveSection === "reviews"
    ? auditT("managementReviews")
    : effectiveSection === "corrective-actions"
      ? t("correctiveActions")
      : auditT("internalAudits");
  useScreenTitle(pageTitle);

  const savedRowScopeKey = JSON.stringify([
    isListView ? effectiveSection : `record:${route.auditId ?? route.reviewId ?? route.nonconformityId}`,
    route.status,
    effectiveSection === "corrective-actions" ? route.source : [],
    route.q,
    route.page,
    route.before,
  ]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const cadence = useQuery(cadenceQuery(access, canReadCadence && isListView && effectiveSection !== "corrective-actions"));

  // Honor `?new=audit|review|nonconformity` links on arrival, then remove the parameter.
  useEffect(() => {
    if (!canManageProgram || !route.createKind) return;
    if (route.createKind === "audit") setDrawer({ kind: "plan-audit" });
    else if (route.createKind === "review") setDrawer({ kind: "create-review" });
    else if (route.createKind === "nonconformity") setDrawer({ kind: "create-nc", seed: null });
    onNavigateSearch(buildGovernanceSearch({ ...route, createKind: null }), { replace: true });
  }, [canManageProgram, route, onNavigateSearch]);

  function invalidateReadiness() {
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }

  async function openReviseAuditById(id: string) {
    try {
      const detail = await queryClient.fetchQuery({
        queryKey: governanceKeys.auditDetail(access, id),
        queryFn: ({ signal }) => readInternalAudit(access, id, withRequestTimeout(signal)),
      });
      setDrawer({ kind: "revise-audit", detail });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) return;
      toast.failed(auditT("couldNotLoadTheInternalAuditToEdit"));
    }
  }

  async function openEditReviewById(id: string) {
    try {
      const detail = await queryClient.fetchQuery({
        queryKey: governanceKeys.reviewDetail(access, id),
        queryFn: ({ signal }) => readManagementReview(access, id, withRequestTimeout(signal)),
      });
      setDrawer({ kind: "edit-review", detail });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) return;
      toast.failed(auditT("couldNotLoadTheManagementReviewToEdit"));
    }
  }

  async function openEditNonconformityById(id: string) {
    try {
      const detail = await queryClient.fetchQuery({
        queryKey: governanceKeys.nonconformityDetail(access, id),
        queryFn: ({ signal }) => readNonconformity(access, id, withRequestTimeout(signal)),
      });
      setDrawer({ kind: "edit-nc", detail });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) return;
      toast.failed(t("couldNotLoadTheCorrectiveActionTo"));
    }
  }

  async function openEffectivenessById(id: string) {
    try {
      const detail = await queryClient.fetchQuery({
        queryKey: governanceKeys.nonconformityDetail(access, id),
        queryFn: ({ signal }) => readNonconformity(access, id, withRequestTimeout(signal)),
      });
      setDrawer({ kind: "effectiveness", detail });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) return;
      toast.failed(t("couldNotLoadTheCorrectiveAction"));
    }
  }

  function onAuditSaved(detail: InternalAuditDetail, message: string) {
    setDrawer(null);
    if (isListView && effectiveSection === "audits") markSaved(detail.audit.id);
    queryClient.setQueryData(governanceKeys.auditDetail(access, detail.audit.id), detail);
    void queryClient.invalidateQueries({ queryKey: governanceKeys.auditLists(access) });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.selectorAudits(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.auditRevisions(access, detail.audit.id), exact: true });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.cadence(access), exact: true });
    invalidateReadiness();
    toast.done(message, route.auditId ? undefined : { href: internalAuditHref(detail.audit.id) });
  }

  function refreshReview(id: string) {
    void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewDetail(access, id), exact: true });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewLists(access) });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewRevisions(access, id), exact: true });
  }

  function onReviewSaved(detail: ManagementReviewDetail, message: string) {
    setDrawer(null);
    if (isListView && effectiveSection === "reviews") markSaved(detail.review.id);
    queryClient.setQueryData(governanceKeys.reviewDetail(access, detail.review.id), detail);
    void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewLists(access) });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewRevisions(access, detail.review.id), exact: true });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.cadence(access), exact: true });
    invalidateReadiness();
    toast.done(message, route.reviewId ? undefined : { href: managementReviewHref(detail.review.id) });
  }

  function onNonconformitySaved(detail: NonconformityDetail, message: string) {
    setDrawer(null);
    if (isListView && effectiveSection === "corrective-actions") markSaved(detail.nonconformity.id);
    queryClient.setQueryData(governanceKeys.nonconformityDetail(access, detail.nonconformity.id), detail);
    void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityLists(access) });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.selectorNonconformities(access), exact: true });
    void queryClient.invalidateQueries({
      queryKey: governanceKeys.nonconformityRevisions(access, detail.nonconformity.id),
      exact: true,
    });
    if (detail.internalAuditSource?.auditId) {
      void queryClient.invalidateQueries({
        queryKey: governanceKeys.auditDetail(access, detail.internalAuditSource.auditId),
        exact: true,
      });
    }
    if (detail.engagementSource?.engagementId) {
      void queryClient.invalidateQueries({
        queryKey: governanceKeys.engagementNonconformities(access, detail.engagementSource.engagementId),
        exact: true,
      });
    }
    invalidateReadiness();
    toast.done(message, route.nonconformityId ? undefined : { href: nonconformityHref(detail.nonconformity.id) });
  }

  const primaryAction = canManageProgram ? (
    effectiveSection === "reviews" ? (
      <Button data-create-action="true" label={auditT("newManagementReview")} variant="primary" onClick={() => setDrawer({ kind: "create-review" })} />
    ) : effectiveSection === "corrective-actions" ? (
      <Button data-create-action="true"
        data-command-id="create-corrective-action"
        label={t("newCorrectiveAction")}
        icon={<Icon icon="oc:add" />}
        variant="primary"
        onClick={() => setDrawer({ kind: "create-nc", seed: null })}
      />
    ) : (
      <Button data-create-action="true" label={auditT("planInternalAudit")} variant="primary" onClick={() => setDrawer({ kind: "plan-audit" })} />
    )
  ) : undefined;

  const activeModal = (
    <OverlayPresence value={drawer}>
      {(active) => {
        switch (active.kind) {
          case "cadence":
            return (
              <CadenceDialog
                access={access}
                cadence={cadence.data}
                onSaved={(updated) => {
                  setDrawer(null);
                  queryClient.setQueryData(governanceKeys.cadence(access), updated);
                  invalidateReadiness();
                  toast.done(auditT("reviewCadencesSaved"));
                }}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "plan-audit":
            return (
              <InternalAuditFormDrawer
                access={access}
                existing={null}
                onSaved={onAuditSaved}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "revise-audit":
            return (
              <InternalAuditFormDrawer
                access={access}
                existing={active.detail}
                onSaved={onAuditSaved}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "add-finding":
            return (
              <RecordFindingDrawer
                access={access}
                audit={active.detail}
                onSaved={(updated) => {
                  const id = updated.audit.id;
                  setDrawer(null);
                  if (isListView && effectiveSection === "audits") markSaved(id);
                  queryClient.setQueryData(governanceKeys.auditDetail(access, id), updated);
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.auditLists(access) });
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.selectorAudits(access), exact: true });
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.auditRevisions(access, id), exact: true });
                  invalidateReadiness();
                  toast.done(auditT("auditFindingRecorded"));
                }}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "create-review":
            return (
              <ManagementReviewFormDrawer
                access={access}
                existing={null}
                onSaved={onReviewSaved}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "edit-review":
            return (
              <ManagementReviewFormDrawer
                access={access}
                existing={active.detail}
                onSaved={onReviewSaved}
                onRefresh={() => refreshReview(active.detail.review.id)}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "edit-review-input":
            return (
              <EditReviewInputDrawer
                access={access}
                detail={active.detail}
                inputKey={active.inputKey}
                onSaved={onReviewSaved}
                onRefresh={() => refreshReview(active.detail.review.id)}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "add-review-decision":
            return (
              <AddReviewDecisionDrawer
                access={access}
                detail={active.detail}
                onSaved={onReviewSaved}
                onRefresh={() => refreshReview(active.detail.review.id)}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "add-review-action":
            return (
              <AddReviewActionDrawer
                access={access}
                review={active.detail}
                onSaved={(updated) => {
                  const id = updated.review.id;
                  setDrawer(null);
                  if (isListView && effectiveSection === "reviews") markSaved(id);
                  queryClient.setQueryData(governanceKeys.reviewDetail(access, id), updated);
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewLists(access) });
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewRevisions(access, id), exact: true });
                  invalidateReadiness();
                  toast.done(auditT("reviewActionAdded"));
                }}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "create-nc":
            return (
              <NonconformityFormDrawer
                access={access}
                existing={null}
                seed={active.seed}
                canManageProgram={canManageProgram}
                onSaved={onNonconformitySaved}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "edit-nc":
            return (
              <NonconformityFormDrawer
                nextStatus={active.nextStatus}
                access={access}
                existing={active.detail}
                canManageProgram={canManageProgram}
                onSaved={onNonconformitySaved}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
          case "effectiveness":
            return (
              <EffectivenessReviewDrawer
                access={access}
                detail={active.detail}
                onStale={() => {
                  const id = active.detail.nonconformity.id;
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityDetail(access, id) });
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityLists(access) });
                  void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityRevisions(access, id) });
                }}
                onSaved={onNonconformitySaved}
                onClose={() => setDrawer(null)}
                onAccessChange={onAccessChange}
              />
            );
        }
      }}
    </OverlayPresence>
  );

  if (route.auditId) {
    if (!canReadProgramRecords) {
      return (
        <Page type="record" hideHeader>
          <EmptyState
            headingLevel={1}
            title={auditT("internalAuditsAreNotAvailable")}
            description={t("youCanViewAndUpdateCorrectiveActions")}
            actions={
              <Button
                label={t("goToCorrectiveActions")}
                variant="secondary"
                onClick={() => navigate({ auditId: null, revision: null, engagementId: null, tab: null, section: "corrective-actions" })}
              />
            }
          />
        </Page>
      );
    }
    return (
      <InternalAuditRecord
        access={access}
        auditId={route.auditId}
        pinned={pinnedRead}
        listHref={listHref}
        rawTab={route.tab}
        operator={canManageProgram}
        overlays={activeModal}
        onBack={() => navigate({ auditId: null, revision: null, engagementId: null, tab: null, section: "audits" })}
        onTab={(tab) => navigate({ tab }, true)}
        onRevise={(detail) => setDrawer({ kind: "revise-audit", detail })}
        onAddFinding={(detail) => setDrawer({ kind: "add-finding", detail })}
        onRaiseNonconformity={(detail, finding) =>
          setDrawer({ kind: "create-nc", seed: seedFromAuditFinding(detail, finding) })}
      />
    );
  }

  if (route.reviewId) {
    if (!canReadProgramRecords) {
      return (
        <Page type="record" hideHeader>
          <EmptyState
            headingLevel={1}
            title={auditT("managementReviewsAreNotAvailable")}
            description={t("youCanViewAndUpdateCorrectiveActions")}
            actions={
              <Button
                label={t("goToCorrectiveActions")}
                variant="secondary"
                onClick={() => navigate({ reviewId: null, revision: null, engagementId: null, tab: null, section: "corrective-actions" })}
              />
            }
          />
        </Page>
      );
    }
    return (
      <ManagementReviewRecord
        key={route.reviewId}
        access={access}
        reviewId={route.reviewId}
        pinned={pinnedRead}
        listHref={listHref}
        rawTab={route.tab}
        operator={canManageProgram}
        overlays={activeModal}
        onBack={() => navigate({ reviewId: null, revision: null, engagementId: null, tab: null, section: "reviews" })}
        onTab={(tab) => navigate({ tab }, true)}
        onEdit={(detail) => setDrawer({ kind: "edit-review", detail })}
        onEditInput={(detail, inputKey) => setDrawer({ kind: "edit-review-input", detail, inputKey })}
        onAddDecision={(detail) => setDrawer({ kind: "add-review-decision", detail })}
        onAddAction={(detail) => setDrawer({ kind: "add-review-action", detail })}
        onChanged={(message) => {
          const id = route.reviewId!;
          void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewDetail(access, id), exact: true });
          void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewLists(access) });
          void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewRevisions(access, id), exact: true });
          void queryClient.invalidateQueries({ queryKey: governanceKeys.cadence(access), exact: true });
          invalidateReadiness();
          toast.done(message);
        }}
        onAccessChange={onAccessChange}
      />
    );
  }

  if (route.nonconformityId) {
    return (
      <NonconformityRecord
        access={access}
        nonconformityId={route.nonconformityId}
        pinned={pinnedRead}
        listHref={listHref}
        rawTab={route.tab}
        canReadProgramRecords={canReadProgramRecords}
        canManageProgram={canManageProgram}
        canUpdateNonconformity={canUpdateNonconformity}
        overlays={activeModal}
        onBack={() => navigate({
          nonconformityId: null,
          revision: null,
          engagementId: null,
          tab: null,
          section: "corrective-actions",
        })}
        onTab={(tab) => navigate({ tab }, true)}
        onEdit={(detail, nextStatus) => setDrawer({ kind: "edit-nc", detail, nextStatus })}
        onReviewEffectiveness={(detail) => setDrawer({ kind: "effectiveness", detail })}
        onAccessChange={onAccessChange}
      />
    );
  }

  const hasAuditCadence = Boolean(
    cadence.data
    && (
      cadence.data.internalAudit.intervalMonths !== null
      || cadence.data.internalAudit.nextDueOn !== null
    ),
  );
  const hasReviewCadence = Boolean(
    cadence.data
    && (
      cadence.data.managementReview.intervalMonths !== null
      || cadence.data.managementReview.nextDueOn !== null
    ),
  );

  const cadenceFacts = !canReadCadence || !cadence.data || effectiveSection === "corrective-actions" ? undefined
    : effectiveSection === "reviews" ? (
      hasReviewCadence ? (
        <Facts placement="page" aria-label={auditT("governanceReviewCadences")}>
          <MetadataListItem label={auditT("managementReviewCadence")}>
            <CadenceIntervalText intervalMonths={cadence.data.managementReview.intervalMonths} />
          </MetadataListItem>
          <MetadataListItem label={auditT("nextManagementReview")}>
            <CadenceDueText schedule={cadence.data.managementReview} asOf={cadence.data.asOf} />
          </MetadataListItem>
        </Facts>
      ) : undefined
    ) : hasAuditCadence ? (
      <Facts placement="page" aria-label={auditT("governanceReviewCadences")}>
        <MetadataListItem label={auditT("internalAuditCadence")}>
          <CadenceIntervalText intervalMonths={cadence.data.internalAudit.intervalMonths} />
        </MetadataListItem>
        <MetadataListItem label={auditT("nextInternalAudit")}>
          <CadenceDueText schedule={cadence.data.internalAudit} asOf={cadence.data.asOf} />
        </MetadataListItem>
      </Facts>
    ) : undefined;

  const secondaryActions = canManageProgram && effectiveSection !== "corrective-actions" ? (
    <PageHeaderMenu
      label={effectiveSection === "reviews" ? auditT("moreManagementReviewActions") : auditT("moreInternalAuditActions")}
      items={[{ label: auditT("setReviewCadences"), onClick: () => setDrawer({ kind: "cadence" }) }]}
    />
  ) : undefined;

  const registerShell: GovernanceRegisterShellProps = {
    title: pageTitle,
    primaryAction,
    secondaryActions,
    facts: cadenceFacts,
    overlays: activeModal,
  };

  if (canReadProgramRecords && effectiveSection === "audits") {
    return (
      <InternalAuditsSection
        access={access}
        route={route}
        operator={canManageProgram}
        shell={registerShell}
        hasOpenDrawer={drawer !== null}
        recentlySavedRowId={recentlySavedRowId}
        onRecentlySavedEnd={clearSaved}
        onNavigate={navigate}
        onPlanAudit={() => setDrawer({ kind: "plan-audit" })}
        onReviseAudit={(id) => void openReviseAuditById(id)}
      />
    );
  }

  if (canReadProgramRecords && effectiveSection === "reviews") {
    return (
      <ManagementReviewsSection
        access={access}
        route={route}
        operator={canManageProgram}
        shell={registerShell}
        hasOpenDrawer={drawer !== null}
        recentlySavedRowId={recentlySavedRowId}
        onRecentlySavedEnd={clearSaved}
        onNavigate={navigate}
        onCreateReview={() => setDrawer({ kind: "create-review" })}
        onEditReview={(id) => void openEditReviewById(id)}
      />
    );
  }

  return (
    <NonconformitiesSection
      access={access}
      route={route}
      canManageProgram={canManageProgram}
      canReadProgramRecords={canReadProgramRecords}
      canUpdateNonconformity={canUpdateNonconformity}
      shell={registerShell}
      hasOpenDrawer={drawer !== null}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={clearSaved}
      onNavigate={navigate}
      onRecordNonconformity={() => setDrawer({ kind: "create-nc", seed: null })}
      onEditNonconformity={(id) => void openEditNonconformityById(id)}
      onReviewEffectiveness={(id) => void openEffectivenessById(id)}
      onAccessChange={onAccessChange}
    />
  );
}
