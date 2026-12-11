import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { viewForPath } from "../routes/paths";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import { starterKeys } from "../starter-controls/queries";
import { readLibrary } from "../starter-controls/transport";
import { useActionToast } from "../ui/feedback";
import { Page, Region } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import LinkControlsDrawer, { type LinkStart } from "./LinkControlsDrawer";
import { listRequiredPolicies } from "./linksTransport";
import PolicyDraftForm from "./PolicyDraftForm";
import {
  clearOpenedPolicy,
  peekOpenedPolicy,
  rememberOpenedPolicy,
  setPolicyRecordHandoff,
} from "./policyHandoff";
import PolicyRegister from "./PolicyRegister";
import { policyRecordSearch } from "./policyRoute";
import { policyLinkKeys, useLinkQuery } from "./queries";
import RequiredPolicies, { type CreatedFromRow, type RequiredPoliciesState } from "./RequiredPolicies";
import TemplateDrawer from "./TemplateDrawer";
import { entryOfControl, templateForEntry } from "./templatePlan";
import { listPolicyTemplates } from "./templatesTransport";
import type { Policy } from "./transport";
import { usePolicyLibrary } from "./usePolicyLibrary";

export default function PolicyLibrary({
  access,
  sessionKey,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  sessionKey: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = usePolicyLibrary(access, onAccessChange);
  const { records } = vm;
  const canManagePolicies = reachesSection(access, "managePolicies");
  const required = useLinkQuery(
    policyLinkKeys.required(access),
    (signal) => listRequiredPolicies(access, signal),
    undefined,
    canManagePolicies,
  );
  const canUseTemplates = reachesSection(access, "policyTemplates");
  const templates = useLinkQuery(policyLinkKeys.templates(access), (signal) => listPolicyTemplates(access, signal), undefined, canUseTemplates);
  const library = useLinkQuery(starterKeys.library(access), (signal) => readLibrary(access, signal), undefined, canUseTemplates);
  const toast = useActionToast();
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(sessionKey);
  const [linkStart, setLinkStart] = useState<LinkStart>();
  /** Set while the template drawer is open; `id` is the template a required-policy row started it on. */
  const [templateStart, setTemplateStart] = useState<{ id?: string }>();
  const [starterEntry, setStarterEntry] = useState<string>();
  /** The control a row's flow created and the starter entry that row stood for. */
  const [createdFromRow, setCreatedFromRow] = useState<CreatedFromRow>();
  const [returnFocusId] = useState(() => peekOpenedPolicy(sessionKey));
  const newButton = useRef<HTMLButtonElement>(null);
  const rows = useRef(new Map<string, HTMLButtonElement | null>());
  const focusedReturn = useRef(false);
  const wasCreating = useRef(false);
  const cursor = records.page?.nextBefore ?? null;

  const hasPolicies = (records.page?.items.length ?? 0) > 0;
  const requiredState: RequiredPoliciesState = required.data ? { status: "ready", ...required.data }
    : required.status === "error" || required.status === "unavailable" ? { status: "error" } : { status: "loading" };

  const rowRef = useCallback((id: string) => (button: HTMLButtonElement | null) => {
    rows.current.set(id, button);
  }, []);

  useEffect(() => {
    if (!returnFocusId) return;
    if (records.status === "error" || records.status === "unavailable") {
      clearOpenedPolicy(sessionKey, returnFocusId);
    }
  }, [records.status, returnFocusId, sessionKey]);

  useEffect(() => () => {
    if (returnFocusId && viewForPath(window.location.pathname) !== "policies") {
      clearOpenedPolicy(sessionKey, returnFocusId);
    }
  }, [returnFocusId, sessionKey]);

  useLayoutEffect(() => {
    if (!returnFocusId || focusedReturn.current || vm.creating) return;
    if (!records.page || (canManagePolicies && requiredState.status === "loading")) return;
    focusedReturn.current = true;
    clearOpenedPolicy(sessionKey, returnFocusId);
    const row = rows.current.get(returnFocusId);
    (row ?? newButton.current)?.focus();
  }, [canManagePolicies, records.page, requiredState.status, returnFocusId, sessionKey, vm.creating]);

  useLayoutEffect(() => {
    if (!vm.creating && wasCreating.current) {
      newButton.current?.focus();
    }
    wasCreating.current = vm.creating;
  }, [vm.creating]);

  const templateOf = (target: { controlId: string } | { starterEntryId: string }) => {
    if (!templates.data || !library.data) return undefined;
    const entryId = "starterEntryId" in target ? target.starterEntryId : entryOfControl(library.data, target.controlId);
    return templateForEntry(templates.data, entryId)?.id;
  };
  const openTemplates = (opener: HTMLButtonElement, id?: string) => {
    // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
    opener.focus();
    toast.clearFailures();
    setTemplateStart({ id });
  };
  const selectPolicy = (policy: Policy) => {
    if (!vm.canChoose) return;
    const publication = policy.latestPublishedRevision !== null && policy.lastPublishedAt !== null
      ? { revision: policy.latestPublishedRevision, publishedAt: policy.lastPublishedAt }
      : undefined;
    setPolicyRecordHandoff(sessionKey, policy.id, {
      title: policy.title,
      minimum: policy.currentRevision,
      publication,
    });
    rememberOpenedPolicy(sessionKey, policy.id);
    onNavigateSearch(policyRecordSearch(policy.id), { replace: false, settled: true });
  };

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState
          title="Policies unavailable"
          headingLevel={2}
          description="Policies are not available for your current workspace access. Ask a workspace administrator if you need access."
        />
      </Page>
    );
  }
  if (!records.page && records.status === "loading") return <WorkspacePending view="policies" />;

  const headerActions = canManagePolicies || canUseTemplates ? (
    <>
      {canUseTemplates && (
        <Button label="Start from template" variant="secondary" isDisabled={!vm.canChoose}
          onClick={(event) => openTemplates(event.currentTarget)} />
      )}
      {canManagePolicies && (
        <Button label="New policy" variant="primary" ref={newButton} isDisabled={!vm.canChoose} onClick={vm.create} />
      )}
    </>
  ) : undefined;

  const overlays = canManagePolicies || canUseTemplates ? (
    <>
      <OverlayPresence value={canManagePolicies ? (linkStart ?? null) : null}>
        {(activeStart) => (
          <LinkControlsDrawer access={access} isOpen
            start={activeStart} onClose={() => setLinkStart(undefined)} onScopeFailure={required.rejectScope}
            onLinked={(links) => {
              setLinkStart(undefined);
              markSaved(links[0]?.policy.policyId);
              toast.done(`${links[0]?.policy.title ?? "Policy"} linked to ${links.length === 1 ? links[0]?.controlTitle : `${links.length} controls`}.`);
            }} />
        )}
      </OverlayPresence>
      <OverlayPresence value={canManagePolicies ? (starterEntry ?? null) : null}>
        {(activeEntryId) => (
          <StarterControlsDrawer access={access} search={search} openOn="controls"
            entryId={activeEntryId}
            onClose={({ controlIds }) => {
              if (controlIds[0] !== undefined) setCreatedFromRow({ controlId: controlIds[0], entryId: activeEntryId });
              setStarterEntry(undefined);
              required.refetch();
            }}
            onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
        )}
      </OverlayPresence>
      <OverlayPresence value={canUseTemplates ? (templateStart ?? null) : null}>
        {(activeTemplate) => (
          <TemplateDrawer access={access} isOpen initialId={activeTemplate.id}
            templates={templates} library={library} onClose={() => setTemplateStart(undefined)} onScopeFailure={required.rejectScope}
            onSaved={() => void records.load(null)}
            onCreated={(draft) => {
              setTemplateStart(undefined);
              setPolicyRecordHandoff(sessionKey, draft.revision.policyId, {
                title: draft.revision.title,
                minimum: draft.revision.revision,
                receipt: { revision: draft.revision, message: `${draft.template.title} draft saved.` },
                templateDraft: draft,
              });
              rememberOpenedPolicy(sessionKey, draft.revision.policyId);
              onNavigateSearch(policyRecordSearch(draft.revision.policyId), { replace: false, settled: true });
            }} />
        )}
      </OverlayPresence>
      <OverlayPresence value={canManagePolicies && vm.creating}>
        <PolicyDraftForm
          busy={vm.writing}
          error={vm.error}
          onCancel={vm.cancel}
          returnFocusFallbackRef={newButton}
          onSave={(draft) => {
            vm.createDraft(draft, (revision) => {
              setPolicyRecordHandoff(sessionKey, revision.policyId, {
                title: revision.title,
                minimum: revision.revision,
                receipt: { revision, message: `Draft revision ${revision.revision} saved.` },
              });
              rememberOpenedPolicy(sessionKey, revision.policyId);
              onNavigateSearch(policyRecordSearch(revision.policyId), { replace: false, settled: true });
            });
          }}
        />
      </OverlayPresence>
    </>
  ) : undefined;

  return (
    <Page
      type="register"
      description="Policy versions with their approvals, effective dates and review dates."
      actions={headerActions}
      overlays={overlays}
    >
      {canManagePolicies && (
        <RequiredPolicies state={requiredState} actionLabel={hasPolicies ? "Link policy" : "New policy"} hasPolicies={hasPolicies}
          canAct={vm.canChoose && records.page !== undefined}
          onAct={(row) => (hasPolicies ? setLinkStart({ controls: [{ id: row.controlId, title: row.controlTitle }] }) : vm.create())}
          createdFromRow={createdFromRow}
          templateOf={canUseTemplates ? templateOf : () => undefined}
          onUseTemplate={(id, opener) => openTemplates(opener, id)}
          onAddStarter={(entryId, opener) => {
            // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
            opener.focus();
            toast.clearFailures();
            setStarterEntry(entryId);
          }}
          onRetry={required.refetch} />
      )}
      {/* All policies waits below the required policies' skeleton, so their rows arriving never push it down the page. */}
      {(!canManagePolicies || requiredState.status !== "loading") && (
        <Region title="All policies" headingId="all-policies-heading">
          {records.page && (
            <PolicyRegister
              policies={records.page.items}
              canOpen={vm.canChoose}
              canManage={canManagePolicies}
              onOpen={selectPolicy}
              rowRef={rowRef}
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
            />
          )}
          <ScopePageActions label="policies" status={records.status} hasOlder={cursor !== null}
            disabled={vm.writing || vm.creating} load={() => void records.load(cursor)} />
        </Region>
      )}
    </Page>
  );
}
