import { Button } from "@astryxdesign/core/Button";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { PageHeader, PageHeaderMenu } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { reachesSection } from "../workspace-session/capabilities";
import CadenceDialog from "./CadenceDialog";
import { INTERNAL_AUDITS_DESCRIPTION } from "./constants";
import { InternalAuditFormDrawer, RecordFindingDrawer } from "./InternalAuditDrawers";
import InternalAuditRecord from "./InternalAuditRecord";
import InternalAuditsSection from "./InternalAuditsSection";
import { AddReviewActionDrawer, ManagementReviewFormDrawer } from "./ManagementReviewDrawers";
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
  NonconformityDetail,
} from "./types";

type ActiveDrawer =
  | { kind: "cadence" }
  | { kind: "plan-audit" }
  | { kind: "revise-audit"; detail: InternalAuditDetail }
  | { kind: "add-finding"; detail: InternalAuditDetail }
  | { kind: "create-review" }
  | { kind: "edit-review"; detail: ManagementReviewDetail }
  | { kind: "add-review-action"; detail: ManagementReviewDetail }
  | { kind: "create-nc"; seed?: NonconformitySeed | null }
  | { kind: "edit-nc"; detail: NonconformityDetail }
  | { kind: "effectiveness"; detail: NonconformityDetail };

/**
 * Internal audits, management reviews, and corrective actions workspace view.
 * Follows DESIGN.md pattern 1 (register list + peek + full record page) and pattern 2 (FormDrawer),
 * with single-fact cadence Dialog in PageHeaderMenu (DESIGN-GATE #3).
 */
export default function InternalAuditsView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = useMemo(() => parseGovernanceRoute(search), [search]);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const operator = reachesSection(access, "manageGovernance");
  const canReadCadence = reachesSection(access, "governanceCadence");
  const [drawer, setDrawer] = useState<ActiveDrawer | null>(null);

  const navigate = (next: Partial<GovernanceRoute>, replace = false) => {
    onNavigateSearch(buildGovernanceSearch({ ...route, ...next }), { replace });
  };

  // Reviewers never call GET /api/governance/cadence (operator-only management route).
  const isListView = !route.auditId && !route.reviewId && !route.nonconformityId;
  const cadence = useQuery(cadenceQuery(access, canReadCadence && isListView));
  useEffect(() => {
    const err = cadence.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [cadence.error, onAccessChange]);

  // Honor `?new=audit|review|nonconformity` links on arrival, then remove the parameter.
  useEffect(() => {
    if (!operator || !route.createKind) return;
    if (route.createKind === "audit") setDrawer({ kind: "plan-audit" });
    else if (route.createKind === "review") setDrawer({ kind: "create-review" });
    else if (route.createKind === "nonconformity") setDrawer({ kind: "create-nc", seed: null });
    onNavigateSearch(buildGovernanceSearch({ ...route, createKind: null }), { replace: true });
  }, [operator, route, onNavigateSearch]);

  async function openReviseAuditById(id: string) {
    try {
      const detail = await queryClient.fetchQuery({
        queryKey: governanceKeys.auditDetail(access, id),
        queryFn: ({ signal }) => readInternalAudit(access, id, signal),
      });
      setDrawer({ kind: "revise-audit", detail });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed("Could not load the internal audit to edit.");
    }
  }

  async function openEditReviewById(id: string) {
    try {
      const detail = await queryClient.fetchQuery({
        queryKey: governanceKeys.reviewDetail(access, id),
        queryFn: ({ signal }) => readManagementReview(access, id, signal),
      });
      setDrawer({ kind: "edit-review", detail });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed("Could not load the management review to edit.");
    }
  }

  async function openEffectivenessById(id: string) {
    try {
      const detail = await queryClient.fetchQuery({
        queryKey: governanceKeys.nonconformityDetail(access, id),
        queryFn: ({ signal }) => readNonconformity(access, id, signal),
      });
      setDrawer({ kind: "effectiveness", detail });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed("Could not load the corrective action.");
    }
  }

  function onAuditSaved(detail: InternalAuditDetail, message: string) {
    setDrawer(null);
    queryClient.setQueryData(governanceKeys.auditDetail(access, detail.audit.id), detail);
    void queryClient.invalidateQueries({ queryKey: governanceKeys.audits(access) });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.cadence(access) });
    toast.done(message, route.auditId ? undefined : { href: internalAuditHref(detail.audit.id) });
  }

  function onReviewSaved(detail: ManagementReviewDetail, message: string) {
    setDrawer(null);
    queryClient.setQueryData(governanceKeys.reviewDetail(access, detail.review.id), detail);
    void queryClient.invalidateQueries({ queryKey: governanceKeys.reviews(access) });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.cadence(access) });
    toast.done(message, route.reviewId ? undefined : { href: managementReviewHref(detail.review.id) });
  }

  function onNonconformitySaved(detail: NonconformityDetail, message: string) {
    setDrawer(null);
    queryClient.setQueryData(governanceKeys.nonconformityDetail(access, detail.nonconformity.id), detail);
    void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformities(access) });
    if (detail.nonconformity.internalAuditId) {
      void queryClient.invalidateQueries({
        queryKey: governanceKeys.auditDetail(access, detail.nonconformity.internalAuditId),
      });
    }
    toast.done(message, route.nonconformityId ? undefined : { href: nonconformityHref(detail.nonconformity.id) });
  }

  const primaryAction = operator ? (
    route.section === "reviews" ? (
      <Button label="New management review" variant="primary" onClick={() => setDrawer({ kind: "create-review" })} />
    ) : route.section === "corrective-actions" ? (
      <Button
        label="Record nonconformity"
        variant="primary"
        onClick={() => setDrawer({ kind: "create-nc", seed: null })}
      />
    ) : (
      <Button label="Plan internal audit" variant="primary" onClick={() => setDrawer({ kind: "plan-audit" })} />
    )
  ) : undefined;

  const activeModal = drawer && (() => {
    switch (drawer.kind) {
      case "cadence":
        return (
          <CadenceDialog
            access={access}
            cadence={cadence.data}
            onSaved={(updated) => {
              setDrawer(null);
              queryClient.setQueryData(governanceKeys.cadence(access), updated);
              toast.done("Review cadences saved.");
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
            existing={drawer.detail}
            onSaved={onAuditSaved}
            onClose={() => setDrawer(null)}
            onAccessChange={onAccessChange}
          />
        );
      case "add-finding":
        return (
          <RecordFindingDrawer
            access={access}
            audit={drawer.detail}
            onSaved={(updated) => {
              const id = updated.audit.id;
              setDrawer(null);
              queryClient.setQueryData(governanceKeys.auditDetail(access, id), updated);
              void queryClient.invalidateQueries({ queryKey: governanceKeys.audits(access) });
              toast.done("Audit finding recorded.");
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
            existing={drawer.detail}
            onSaved={onReviewSaved}
            onClose={() => setDrawer(null)}
            onAccessChange={onAccessChange}
          />
        );
      case "add-review-action":
        return (
          <AddReviewActionDrawer
            access={access}
            review={drawer.detail}
            onSaved={(updated) => {
              const id = updated.review.id;
              setDrawer(null);
              queryClient.setQueryData(governanceKeys.reviewDetail(access, id), updated);
              toast.done("Review action added.");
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
            seed={drawer.seed}
            onSaved={onNonconformitySaved}
            onClose={() => setDrawer(null)}
            onAccessChange={onAccessChange}
          />
        );
      case "edit-nc":
        return (
          <NonconformityFormDrawer
            access={access}
            existing={drawer.detail}
            onSaved={onNonconformitySaved}
            onClose={() => setDrawer(null)}
            onAccessChange={onAccessChange}
          />
        );
      case "effectiveness":
        return (
          <EffectivenessReviewDrawer
            access={access}
            detail={drawer.detail}
            onSaved={onNonconformitySaved}
            onClose={() => setDrawer(null)}
            onAccessChange={onAccessChange}
          />
        );
    }
  })();

  if (route.auditId) {
    return (
      <SizeProvider value="lg">
        <InternalAuditRecord
          access={access}
          auditId={route.auditId}
          rawTab={route.tab}
          operator={operator}
          onBack={() => navigate({ auditId: null, tab: null, section: "audits" })}
          onTab={(tab) => navigate({ tab }, true)}
          onRevise={(detail) => setDrawer({ kind: "revise-audit", detail })}
          onAddFinding={(detail) => setDrawer({ kind: "add-finding", detail })}
          onRaiseNonconformity={(detail, finding) =>
            setDrawer({ kind: "create-nc", seed: seedFromAuditFinding(detail, finding) })}
          onAccessChange={onAccessChange}
        />
        {activeModal}
      </SizeProvider>
    );
  }

  if (route.reviewId) {
    return (
      <SizeProvider value="lg">
        <ManagementReviewRecord
          access={access}
          reviewId={route.reviewId}
          rawTab={route.tab}
          operator={operator}
          onBack={() => navigate({ reviewId: null, tab: null, section: "reviews" })}
          onTab={(tab) => navigate({ tab }, true)}
          onEdit={(detail) => setDrawer({ kind: "edit-review", detail })}
          onAddAction={(detail) => setDrawer({ kind: "add-review-action", detail })}
          onChanged={(message) => {
            void queryClient.invalidateQueries({ queryKey: governanceKeys.reviewDetail(access, route.reviewId!) });
            void queryClient.invalidateQueries({ queryKey: governanceKeys.reviews(access) });
            void queryClient.invalidateQueries({ queryKey: governanceKeys.cadence(access) });
            toast.done(message);
          }}
          onAccessChange={onAccessChange}
        />
        {activeModal}
      </SizeProvider>
    );
  }

  if (route.nonconformityId) {
    return (
      <SizeProvider value="lg">
        <NonconformityRecord
          access={access}
          nonconformityId={route.nonconformityId}
          rawTab={route.tab}
          operator={operator}
          onBack={() => navigate({ nonconformityId: null, tab: null, section: "corrective-actions" })}
          onTab={(tab) => navigate({ tab }, true)}
          onEdit={(detail) => setDrawer({ kind: "edit-nc", detail })}
          onReviewEffectiveness={(detail) => setDrawer({ kind: "effectiveness", detail })}
          onAccessChange={onAccessChange}
        />
        {activeModal}
      </SizeProvider>
    );
  }

  return (
    <SizeProvider value="lg">
      <VStack gap={4}>
        <PageHeader
          title="Internal audits"
          description={INTERNAL_AUDITS_DESCRIPTION}
          primaryAction={primaryAction}
          secondaryActions={operator ? (
            <PageHeaderMenu
              label="More internal audit actions"
              items={[{ label: "Set review cadences", onClick: () => setDrawer({ kind: "cadence" }) }]}
            />
          ) : undefined}
        />

        {operator && (
          cadence.isLoading && !cadence.data ? (
            <Skeleton height="var(--spacing-12)" width="100%" />
          ) : cadence.data ? (
            <Panel>
              <MetadataList orientation="horizontal" columns="multi" aria-label="Governance review cadences">
                <MetadataListItem label="Internal audit cadence">
                  <CadenceIntervalText intervalMonths={cadence.data.internalAudit.intervalMonths} />
                </MetadataListItem>
                <MetadataListItem label="Next internal audit">
                  <CadenceDueText schedule={cadence.data.internalAudit} asOf={cadence.data.asOf} />
                </MetadataListItem>
                <MetadataListItem label="Management review cadence">
                  <CadenceIntervalText intervalMonths={cadence.data.managementReview.intervalMonths} />
                </MetadataListItem>
                <MetadataListItem label="Next management review">
                  <CadenceDueText schedule={cadence.data.managementReview} asOf={cadence.data.asOf} />
                </MetadataListItem>
              </MetadataList>
            </Panel>
          ) : null
        )}

        <TabList
          value={route.section}
          onChange={(value) => {
            const next = value as GovernanceSection;
            navigate({ section: next, status: "", source: "", q: "", before: null, peek: null }, true);
          }}
          hasDivider
          aria-label="Internal audit sections"
        >
          <Tab value="audits" label="Internal audits" />
          <Tab value="reviews" label="Management reviews" />
          <Tab value="corrective-actions" label="Corrective actions" />
        </TabList>

        {route.section === "audits" && (
          <InternalAuditsSection
            access={access}
            route={route}
            operator={operator}
            onNavigate={navigate}
            onPlanAudit={() => setDrawer({ kind: "plan-audit" })}
            onReviseAudit={(id) => void openReviseAuditById(id)}
            onAccessChange={onAccessChange}
          />
        )}

        {route.section === "reviews" && (
          <ManagementReviewsSection
            access={access}
            route={route}
            operator={operator}
            onNavigate={navigate}
            onCreateReview={() => setDrawer({ kind: "create-review" })}
            onEditReview={(id) => void openEditReviewById(id)}
            onAccessChange={onAccessChange}
          />
        )}

        {route.section === "corrective-actions" && (
          <NonconformitiesSection
            access={access}
            route={route}
            operator={operator}
            onNavigate={navigate}
            onRecordNonconformity={() => setDrawer({ kind: "create-nc", seed: null })}
            onReviewEffectiveness={(id) => void openEffectivenessById(id)}
            onAccessChange={onAccessChange}
          />
        )}
      </VStack>
      {activeModal}
    </SizeProvider>
  );
}
