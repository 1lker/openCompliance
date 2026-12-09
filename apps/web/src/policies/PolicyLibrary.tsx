import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { workspaceHref } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import { starterKeys } from "../starter-controls/queries";
import { readLibrary } from "../starter-controls/transport";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Page, Region, Rows, TightStack } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import LinkControlsDrawer, { type LinkStart } from "./LinkControlsDrawer";
import { listRequiredPolicies } from "./linksTransport";
import PolicyDraftForm from "./PolicyDraftForm";
import PolicyRecord, { type PolicyRecordTab } from "./PolicyRecord";
import PolicyRegister from "./PolicyRegister";
import { policyLinkKeys, reportAccessError, useLinkQuery } from "./queries";
import RequiredPolicies, { type CreatedFromRow, type RequiredPoliciesState } from "./RequiredPolicies";
import TemplateDrawer, { type TemplateDraft } from "./TemplateDrawer";
import { entryOfControl, templateForEntry } from "./templatePlan";
import { listPolicyTemplates } from "./templatesTransport";
import {
  isPolicyRecipientState,
  readPolicy,
  type Policy,
  type PolicyDetail,
  type PolicyRecipientState,
} from "./transport";
import { usePolicyLibrary } from "./usePolicyLibrary";

const VALID_TABS: ReadonlySet<string> = new Set<PolicyRecordTab>([
  "revision",
  "acknowledgements",
  "timeline",
  "controls",
  "history",
]);

function parsePolicySearch(search: string): {
  policyId: string | null;
  tab: PolicyRecordTab;
  status: PolicyRecipientState | undefined;
} {
  const params = new URLSearchParams(search);
  const rawPolicy = params.get("policy");
  const policyId = rawPolicy && rawPolicy.trim().length > 0 ? rawPolicy.trim() : null;
  const rawTab = params.get("tab");
  const tab: PolicyRecordTab = rawTab && VALID_TABS.has(rawTab) ? (rawTab as PolicyRecordTab) : "revision";
  const rawStatus = params.get("status");
  const status = rawStatus && isPolicyRecipientState(rawStatus) ? rawStatus : undefined;
  return { policyId, tab, status };
}

function buildPolicySearch(route: {
  policyId?: string | null;
  tab?: PolicyRecordTab;
  status?: PolicyRecipientState;
}): string {
  const params = new URLSearchParams({ view: "policies" });
  if (route.policyId) {
    params.set("policy", route.policyId);
    if (route.tab && route.tab !== "revision") {
      params.set("tab", route.tab);
    }
    if (route.tab === "acknowledgements" && route.status) {
      params.set("status", route.status);
    }
  }
  return `?${params}`;
}

export default function PolicyLibrary({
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
  const vm = usePolicyLibrary(access, onAccessChange);
  const { panel, records } = vm;
  const route = useMemo(() => parsePolicySearch(search), [search]);
  const onRequiredError = useMemo(() => reportAccessError(onAccessChange), [onAccessChange]);
  const canManagePolicies = reachesSection(access, "managePolicies");
  const required = useLinkQuery(
    policyLinkKeys.required(access),
    (signal) => listRequiredPolicies(access, signal),
    onRequiredError,
    canManagePolicies,
  );
  const canUseTemplates = reachesSection(access, "policyTemplates");
  const templates = useLinkQuery(policyLinkKeys.templates(access), (signal) => listPolicyTemplates(access, signal), onRequiredError, canUseTemplates);
  const library = useLinkQuery(starterKeys.library(access), (signal) => readLibrary(access, signal), onRequiredError, canUseTemplates);
  const toast = useActionToast();
  const [linkStart, setLinkStart] = useState<LinkStart>();
  /** Set while the template drawer is open; `id` is the template a required-policy row started it on. */
  const [templateStart, setTemplateStart] = useState<{ id?: string }>();
  /** The draft the template drawer created, for the notice on its record. */
  const [templateDraft, setTemplateDraft] = useState<TemplateDraft>();
  const [starterEntry, setStarterEntry] = useState<string>();
  /** The control a row's flow created and the starter entry that row stood for. */
  const [createdFromRow, setCreatedFromRow] = useState<CreatedFromRow>();
  const newButton = useRef<HTMLButtonElement>(null);
  const rows = useRef(new Map<string, HTMLButtonElement | null>());
  const opened = useRef<string | undefined>(undefined);
  const prior = useRef(panel.kind);
  const appliedPolicyParam = useRef<string | null>(null);
  const syncedReadyPolicyRef = useRef<string | null>(null);
  const vmRef = useRef(vm);
  vmRef.current = vm;
  const toastRef = useRef(toast);
  toastRef.current = toast;
  const cursor = records.page?.nextBefore ?? null;
  const openId = panel.kind === "ready" ? panel.detail.policy.id : "id" in panel ? panel.id : undefined;
  const receipt = "receipt" in panel ? panel.receipt : undefined;
  const inRecord = panel.kind === "loading" || panel.kind === "error" || panel.kind === "stale" || panel.kind === "ready";
  if (openId) opened.current = openId;

  const rowRef = useCallback((id: string) => (button: HTMLButtonElement | null) => { rows.current.set(id, button); }, []);
  useLayoutEffect(() => {
    if (canManagePolicies && panel.kind === "closed" && prior.current !== "closed" && prior.current !== "new") required.refetch();
    if (panel.kind === "closed" && prior.current !== "closed") {
      const row = opened.current ? rows.current.get(opened.current) : undefined;
      (row ?? newButton.current)?.focus();
    } else if (panel.kind === "closed" && prior.current === "new") {
      newButton.current?.focus();
    }
    prior.current = panel.kind;
  }, [canManagePolicies, panel.kind]);

  const readyToOpenDeepLink = vm.canChoose && records.page !== undefined;
  // Honor URL deep-links (`/policies?policy=<id>&tab=<tab>&status=<status>`) and close the open
  // record when external navigation (Browser Back or sidebar "Policies") clears `?policy=`.
  useEffect(() => {
    const requestedId = route.policyId;
    if (!requestedId) {
      const hadApplied = appliedPolicyParam.current !== null;
      appliedPolicyParam.current = null;
      const currentKind = vmRef.current.panel.kind;
      if (
        hadApplied &&
        !vmRef.current.writing &&
        currentKind !== "closed" &&
        currentKind !== "new"
      ) {
        setTemplateDraft(undefined);
        vmRef.current.close();
      }
      return undefined;
    }
    if (!readyToOpenDeepLink) return undefined;
    if (appliedPolicyParam.current === requestedId) return undefined;
    appliedPolicyParam.current = requestedId;

    const listed = vmRef.current.records.page?.items.find((item) => item.id === requestedId);
    if (listed) {
      vmRef.current.select(listed);
      return undefined;
    }

    let completed = false;
    const controller = new AbortController();
    void readPolicy(access, requestedId, withRequestTimeout(controller.signal)).then(
      (detail) => {
        if (controller.signal.aborted) return;
        completed = true;
        vmRef.current.select(detail.policy);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        completed = true;
        if (!isNotFoundError(failure) && isScopeFailure(failure)) {
          vmRef.current.rejectScope(failure);
          return;
        }
        appliedPolicyParam.current = null;
        toastRef.current.failed("Could not open the linked policy.");
        onNavigateSearch(buildPolicySearch({}), { replace: true, settled: true });
      },
    );
    return () => {
      controller.abort();
      if (!completed && appliedPolicyParam.current === requestedId) appliedPolicyParam.current = null;
    };
  }, [access, onNavigateSearch, readyToOpenDeepLink, route.policyId]);

  // Keep URL aligned ONLY when a newly created/template policy transitions into `ready` while no
  // `?policy=` parameter is set yet — never overwrite external Back/sidebar or cross-policy URL changes.
  useEffect(() => {
    if (panel.kind !== "ready") {
      syncedReadyPolicyRef.current = null;
      return;
    }
    const activeId = panel.detail.policy.id;
    if (syncedReadyPolicyRef.current === activeId) return;
    syncedReadyPolicyRef.current = activeId;
    if (route.policyId !== null) return;
    appliedPolicyParam.current = activeId;
    onNavigateSearch(
      buildPolicySearch({ policyId: activeId, tab: route.tab, status: route.status }),
      { replace: true, settled: true },
    );
  }, [onNavigateSearch, panel, route.policyId, route.status, route.tab]);

  const hasPolicies = (records.page?.items.length ?? 0) > 0;
  const requiredState: RequiredPoliciesState = required.data ? { status: "ready", ...required.data }
    : required.status === "error" || required.status === "unavailable" ? { status: "error" } : { status: "loading" };

  const recordTitle = records.page?.items.find(({ id }) => id === openId)?.title ?? (panel.kind === "ready" ? panel.detail.policy.title : undefined);
  useOwnPageHeader(inRecord);
  useRecordTitle(inRecord ? recordTitle : undefined);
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
    appliedPolicyParam.current = policy.id;
    onNavigateSearch(buildPolicySearch({ policyId: policy.id }), { replace: false, settled: true });
    vm.select(policy);
  };
  const closeRecord = () => {
    if (vm.writing) return;
    setTemplateDraft(undefined);
    appliedPolicyParam.current = null;
    onNavigateSearch(buildPolicySearch({}), { replace: true, settled: true });
    vm.close();
  };

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState title="Policies unavailable" headingLevel={2} />
      </Page>
    );
  }
  if (!records.page && records.status === "loading") return <WorkspacePending view="policies" />;

  if (inRecord) {
    const title = recordTitle ?? "Policy";
    const crumbs = (
      <Breadcrumbs label="Policy navigation">
        <BreadcrumbItem
          href={workspaceHref("policies")}
          onClick={(event) => {
            if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            closeRecord();
          }}
        >
          Policies
        </BreadcrumbItem>
        <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
      </Breadcrumbs>
    );
    if (panel.kind === "loading") {
      return (
        <Page type="record" hideHeader>
          <ContentStack>
            {crumbs}
            <PageSkeleton kind="record" label="Loading policy" />
          </ContentStack>
        </Page>
      );
    }
    if (panel.kind === "error") {
      return (
        <Page type="record" title={title} breadcrumbs={crumbs}>
          <Banner status={receipt ? "warning" : "error"} role="alert" title={receipt ? receipt.message : "Could not load the policy."}
            description={receipt ? "Could not load the current policy. Retry the read to continue." : undefined}
            endContent={<Button label="Retry" variant="secondary" onClick={vm.retry} />} />
        </Page>
      );
    }
    if (panel.kind === "stale") {
      return (
        <Page type="record" title={title} breadcrumbs={crumbs}>
          <Banner status="warning" role="alert" title="The policy revision changed."
            description="Load the current policy before continuing."
            endContent={<Button label="Reload current policy" variant="secondary" onClick={vm.retry} />} />
        </Page>
      );
    }
    if (panel.kind !== "ready") return null;
    return (
      <PolicyRecord
        key={`${panel.detail.policy.id}:${panel.detail.policy.currentRevision}`}
        detail={panel.detail}
        access={access}
        vm={vm}
        breadcrumbs={crumbs}
        initialTab={route.tab}
        initialStatus={route.status}
        onRouteChange={({ tab, status }) => {
          onNavigateSearch(
            buildPolicySearch({ policyId: panel.detail.policy.id, tab, status }),
            { replace: true, settled: true },
          );
        }}
        onAccessChange={onAccessChange}
        notice={templateDraft && startsFrom(templateDraft, panel.detail) ? <TemplateDraftNotice draft={templateDraft} /> : undefined}
      />
    );
  }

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
      {canManagePolicies && (
        <>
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
        </>
      )}
      {canUseTemplates && (
        <TemplateDrawer access={access} isOpen={templateStart !== undefined} initialId={templateStart?.id}
          templates={templates} library={library} onClose={() => setTemplateStart(undefined)} onScopeFailure={required.rejectScope}
          onSaved={() => void records.load(null)}
          onCreated={(draft) => {
            setTemplateStart(undefined);
            setTemplateDraft(draft);
            vm.open(draft.revision, `${draft.template.title} draft saved.`);
          }} />
      )}
      {canManagePolicies && panel.kind === "new" && (
        <PolicyDraftForm busy={vm.writing} error={vm.error} onCancel={vm.cancel} onSave={(draft) => vm.submit({ kind: "create", draft })} />
      )}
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
            <PolicyRegister policies={records.page.items} canOpen={vm.canChoose} canManage={canManagePolicies} onOpen={selectPolicy} rowRef={rowRef} />
          )}
          <ScopePageActions label="policies" status={records.status} hasOlder={cursor !== null}
            disabled={vm.writing || panel.kind === "new"} load={() => void records.load(cursor)} />
        </Region>
      )}
    </Page>
  );
}

/** Whether the policy's current revision is still the draft the template made: later revisions and later states leave it behind. */
function startsFrom(draft: TemplateDraft, { policy, currentRevision }: PolicyDetail) {
  return draft.revision.policyId === policy.id && draft.revision.revision === currentRevision.revision && currentRevision.state === "draft";
}

/**
 * What follows a draft started from a template: the placeholders it holds to fill in, and the controls the template
 * names that the draft is not linked to because the workspace has not added them.
 */
function TemplateDraftNotice({ draft }: { draft: TemplateDraft }) {
  const { template, notLinked } = draft;
  const count = template.placeholders.length;
  if (count === 0 && notLinked.length === 0) return null;
  return (
    <Banner status="info" collapsible={false} isDismissable
      title={count > 0 ? `${count} ${count === 1 ? "placeholder" : "placeholders"} to fill in before you submit this draft.`
        : `This draft is not linked to ${notLinked.length === 1 ? "a control its template names" : "every control its template names"}.`}
      description={count > 0
        ? "Edit the text in a new draft revision and replace each bracketed placeholder. Submitting is refused while one is left." : undefined}>
      {notLinked.length > 0 && (
        <TightStack>
          <Text as="p">
            {notLinked.length === 1 ? "Not linked to this control, because it is not added yet:"
              : "Not linked to these controls, because they are not added yet:"}
          </Text>
          <Rows aria-label="Controls the draft is not linked to">
            {notLinked.map((control) => <ListItem key={control.entryId} label={<Text dir="auto">{control.title}</Text>} />)}
          </Rows>
        </TightStack>
      )}
    </Banner>
  );
}
