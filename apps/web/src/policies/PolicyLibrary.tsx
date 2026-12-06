import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import { WorkspacePending } from "../WorkspaceFeedback";
import LinkControlsDrawer, { type LinkStart } from "./LinkControlsDrawer";
import { listRequiredPolicies } from "./linksTransport";
import { policyLinkKeys, reportAccessError, useLinkQuery } from "./queries";
import PolicyDraftForm from "./PolicyDraftForm";
import PolicyRecord from "./PolicyRecord";
import PolicyRegister from "./PolicyRegister";
import RequiredPolicies, { type CreatedFromRow, type RequiredPoliciesState } from "./RequiredPolicies";
import "./policies.css";
import { usePolicyLibrary } from "./usePolicyLibrary";
import { PageHeaderActions, PageHeaderDescription } from "../ui/PageHeader";
import { useRecordTitle } from "../ui/documentTitle";

function PolicyRecordPending() {
  return (
    <VStack gap={4} aria-busy="true">
      <VisuallyHidden role="status">Loading policy</VisuallyHidden>
      <VStack gap={4} aria-hidden="true">
        <Skeleton width="min(100%, 24rem)" height="var(--spacing-8)" radius={1} />
        <Skeleton width="100%" height="var(--spacing-16)" radius={1} />
        <Skeleton width="min(100%, 30rem)" height="var(--spacing-8)" radius={1} />
        <Skeleton width="100%" height="var(--spacing-24)" radius={1} />
      </VStack>
    </VStack>
  );
}

export default function PolicyLibrary({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = usePolicyLibrary(access, onAccessChange);
  const { panel, records } = vm;
  const onRequiredError = useMemo(() => reportAccessError(onAccessChange), [onAccessChange]);
  const required = useLinkQuery(policyLinkKeys.required(access), (signal) => listRequiredPolicies(access, signal), onRequiredError);
  const toast = useActionToast();
  const [linkStart, setLinkStart] = useState<LinkStart>();
  const [starterEntry, setStarterEntry] = useState<string>();
  /** The control a row's flow created and the starter entry that row stood for. */
  const [createdFromRow, setCreatedFromRow] = useState<CreatedFromRow>();
  const newButton = useRef<HTMLButtonElement>(null);
  const rows = useRef(new Map<string, HTMLButtonElement | null>());
  const opened = useRef<string | undefined>(undefined);
  const prior = useRef(panel.kind);
  const cursor = records.page?.nextBefore ?? null;
  const openId = panel.kind === "ready" ? panel.detail.policy.id : "id" in panel ? panel.id : undefined;
  const receipt = "receipt" in panel ? panel.receipt : undefined;
  const inRecord = panel.kind === "loading" || panel.kind === "error" || panel.kind === "stale" || panel.kind === "ready";
  if (openId) opened.current = openId;

  const rowRef = useCallback((id: string) => (button: HTMLButtonElement | null) => { rows.current.set(id, button); }, []);
  useLayoutEffect(() => {
    if (panel.kind === "closed" && prior.current !== "closed" && prior.current !== "new") required.refetch();
    if (panel.kind === "closed" && prior.current !== "closed") {
      const row = opened.current ? rows.current.get(opened.current) : undefined;
      (row ?? newButton.current)?.focus();
    } else if (panel.kind === "closed" && prior.current === "new") {
      newButton.current?.focus();
    }
    prior.current = panel.kind;
  }, [panel.kind]);

  const hasPolicies = (records.page?.items.length ?? 0) > 0;
  const requiredState: RequiredPoliciesState = required.data ? { status: "ready", ...required.data }
    : required.status === "error" || required.status === "unavailable" ? { status: "error" } : { status: "loading" };

  const recordTitle = records.page?.items.find(({ id }) => id === openId)?.title ?? (panel.kind === "ready" ? panel.detail.policy.title : undefined);
  useRecordTitle(inRecord ? recordTitle : undefined);

  if (records.status === "unavailable") return <EmptyState title="Policies unavailable" headingLevel={2} />;
  if (!records.page && records.status === "loading") return <WorkspacePending view="policies" />;

  if (inRecord) {
    const title = recordTitle ?? "Policy";
    return (
      <VStack gap={4} className="policy-view">
        <Breadcrumbs label="Policy navigation">
          <BreadcrumbItem onClick={vm.close}>Policies</BreadcrumbItem>
          <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
        </Breadcrumbs>
        {panel.kind === "loading" && <PolicyRecordPending />}
        {panel.kind === "error" && (
          <Banner status={receipt ? "warning" : "error"} role="alert" title={receipt ? receipt.message : "Could not load the policy."}
            description={receipt ? "Could not load the current policy. Retry the read to continue." : undefined}
            endContent={<Button label="Retry loading policy" variant="secondary" onClick={vm.retry} />} />
        )}
        {panel.kind === "stale" && (
          <Banner status="warning" role="alert" title="The policy revision changed."
            description="Load the current policy before continuing."
            endContent={<Button label="Reload current policy" variant="secondary" onClick={vm.retry} />} />
        )}
        {panel.kind === "ready" && (
          <PolicyRecord key={`${panel.detail.policy.id}:${panel.detail.policy.currentRevision}`} detail={panel.detail} access={access} vm={vm}
            onAccessChange={onAccessChange} />
        )}
      </VStack>
    );
  }

  return (
    <VStack gap={4} className="policy-view">
      <PageHeaderDescription>Policy versions with their approvals, effective dates and review dates.</PageHeaderDescription>
      <PageHeaderActions>
        <Button label="New policy" variant="primary" ref={newButton} isDisabled={!vm.canChoose} onClick={vm.create} />
      </PageHeaderActions>
      <RequiredPolicies state={requiredState} actionLabel={hasPolicies ? "Link policy" : "New policy"} hasPolicies={hasPolicies}
        canAct={vm.canChoose && records.page !== undefined}
        onAct={(row) => (hasPolicies ? setLinkStart({ controls: [{ id: row.controlId, title: row.controlTitle }] }) : vm.create())}
        createdFromRow={createdFromRow}
        onAddStarter={(entryId, opener) => {
          // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
          opener.focus();
          toast.clearFailures();
          setStarterEntry(entryId);
        }}
        onRetry={required.refetch} />
      {/* All policies waits below the required policies' skeleton, so their rows arriving never push it down the page. */}
      {requiredState.status !== "loading" && (
        <Region title="All policies" headingId="all-policies-heading">
          {records.page && (
            <PolicyRegister policies={records.page.items} canOpen={vm.canChoose} canCreate={vm.canChoose}
              onOpen={vm.select} onCreate={vm.create} rowRef={rowRef} />
          )}
          <ScopePageActions label="policies" status={records.status} hasOlder={cursor !== null}
            disabled={vm.writing || panel.kind === "new"} load={() => void records.load(cursor)} />
        </Region>
      )}
      <LinkControlsDrawer access={access} isOpen={linkStart !== undefined}
        start={linkStart ?? { controls: [] }} onClose={() => setLinkStart(undefined)} onScopeFailure={required.rejectScope}
        onLinked={(links) => {
          setLinkStart(undefined);
          toast.done(`${links[0]?.policy.title ?? "Policy"} linked to ${links.length === 1 ? links[0]?.controlTitle : `${links.length} controls`}.`);
        }} />
      <StarterControlsDrawer access={access} search={search} openOn={starterEntry === undefined ? undefined : "controls"}
        entryId={starterEntry}
        onClose={({ controlIds }) => {
          if (starterEntry !== undefined && controlIds[0] !== undefined) setCreatedFromRow({ controlId: controlIds[0], entryId: starterEntry });
          setStarterEntry(undefined);
          required.refetch();
        }}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
      {panel.kind === "new" && (
        <PolicyDraftForm busy={vm.writing} error={vm.error} onCancel={vm.cancel} onSave={(draft) => vm.submit({ kind: "create", draft })} />
      )}
    </VStack>
  );
}
