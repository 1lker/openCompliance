import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { workspaceHref } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useActionToast } from "../ui/feedback";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import { starterKeys } from "../starter-controls/queries";
import { readLibrary } from "../starter-controls/transport";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import LinkControlsDrawer, { type LinkStart } from "./LinkControlsDrawer";
import { listRequiredPolicies } from "./linksTransport";
import { policyLinkKeys, reportAccessError, useLinkQuery } from "./queries";
import PolicyDraftForm from "./PolicyDraftForm";
import PolicyRecord from "./PolicyRecord";
import PolicyRegister from "./PolicyRegister";
import RequiredPolicies, { type CreatedFromRow, type RequiredPoliciesState } from "./RequiredPolicies";
import { entryOfControl, templateForEntry } from "./templatePlan";
import TemplateDrawer, { type TemplateDraft } from "./TemplateDrawer";
import { listPolicyTemplates } from "./templatesTransport";
import type { PolicyDetail } from "./transport";
import "./policies.css";
import { usePolicyLibrary } from "./usePolicyLibrary";
import { PageHeader, PageHeaderActions, PageHeaderDescription } from "../ui/PageHeader";
import { useRecordTitle } from "../ui/documentTitle";

function PolicyRecordPending() {
  return (
    <VStack gap={4} aria-busy="true">
      <VisuallyHidden role="status">Loading policy</VisuallyHidden>
      <VStack gap={4} aria-hidden="true">
        <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
          <Skeleton width="min(100%, 22rem)" height="var(--spacing-6)" radius={1} />
          <HStack gap={2} vAlign="center">
            <Skeleton width="9rem" height="var(--spacing-8)" radius={1} />
            <Skeleton width="var(--spacing-8)" height="var(--spacing-8)" radius={1} />
          </HStack>
        </HStack>
        <Panel layout="columns">
          {[0, 1, 2, 3, 4].map((item) => (
            <VStack key={item} gap={1.5}>
              <Skeleton width="min(65%, 5rem)" height="var(--spacing-3)" radius={1} />
              <Skeleton width="min(85%, 9rem)" height="var(--spacing-4)" radius={1} />
            </VStack>
          ))}
        </Panel>
        <VStack gap={3}>
          <HStack gap={4} wrap="wrap">
            <Skeleton width="min(100%, 4.5rem)" height="var(--spacing-5)" radius={1} />
            <Skeleton width="min(100%, 4.5rem)" height="var(--spacing-5)" radius={1} />
            <Skeleton width="min(100%, 8rem)" height="var(--spacing-5)" radius={1} />
            <Skeleton width="min(100%, 4rem)" height="var(--spacing-5)" radius={1} />
          </HStack>
          <Divider />
          <VStack gap={3}>
            <VStack gap={1.5}>
              <Skeleton width="min(100%, 8rem)" height="var(--spacing-5)" radius={1} />
              <Skeleton width="min(100%, 18rem)" height="var(--spacing-3)" radius={1} />
              <Skeleton width="min(100%, 22rem)" height="var(--spacing-3)" radius={1} />
            </VStack>
            <VStack gap={2}>
              <Skeleton width="min(100%, 42rem)" height="var(--spacing-4)" radius={1} />
              <Skeleton width="min(92%, 38rem)" height="var(--spacing-4)" radius={1} />
              <Skeleton width="min(80%, 32rem)" height="var(--spacing-4)" radius={1} />
            </VStack>
          </VStack>
        </VStack>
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
  const closeRecord = () => {
    if (vm.writing) return;
    setTemplateDraft(undefined);
    vm.close();
  };

  if (records.status === "unavailable") return <EmptyState title="Policies unavailable" headingLevel={2} />;
  if (!records.page && records.status === "loading") return <WorkspacePending view="policies" />;

  if (inRecord) {
    const title = recordTitle ?? "Policy";
    return (
      <VStack gap={4} className="policy-view">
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
        {panel.kind === "loading" && <PolicyRecordPending />}
        {panel.kind === "error" && (
          <>
            <PageHeader title={title} />
            <Banner status={receipt ? "warning" : "error"} role="alert" title={receipt ? receipt.message : "Could not load the policy."}
              description={receipt ? "Could not load the current policy. Retry the read to continue." : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={vm.retry} />} />
          </>
        )}
        {panel.kind === "stale" && (
          <>
            <PageHeader title={title} />
            <Banner status="warning" role="alert" title="The policy revision changed."
              description="Load the current policy before continuing."
              endContent={<Button label="Reload current policy" variant="secondary" onClick={vm.retry} />} />
          </>
        )}
        {panel.kind === "ready" && (
          <PolicyRecord key={`${panel.detail.policy.id}:${panel.detail.policy.currentRevision}`} detail={panel.detail} access={access} vm={vm}
            onAccessChange={onAccessChange}
            notice={templateDraft && startsFrom(templateDraft, panel.detail) ? <TemplateDraftNotice draft={templateDraft} /> : undefined} />
        )}
      </VStack>
    );
  }

  return (
    <VStack gap={4} className="policy-view">
      <PageHeaderDescription>Policy versions with their approvals, effective dates and review dates.</PageHeaderDescription>
      <PageHeaderActions>
        {canUseTemplates && (
          <Button label="Start from template" variant="secondary" isDisabled={!vm.canChoose}
            onClick={(event) => openTemplates(event.currentTarget)} />
        )}
        <Button label="New policy" variant="primary" ref={newButton} isDisabled={!vm.canChoose} onClick={vm.create} />
      </PageHeaderActions>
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
      {/* All policies waits below the required policies' skeleton, so their rows arriving never push it down the page. */}
      {requiredState.status !== "loading" && (
        <Region title="All policies" headingId="all-policies-heading">
          {records.page && (
            <PolicyRegister policies={records.page.items} canOpen={vm.canChoose} onOpen={vm.select} rowRef={rowRef} />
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
      {panel.kind === "new" && (
        <PolicyDraftForm busy={vm.writing} error={vm.error} onCancel={vm.cancel} onSave={(draft) => vm.submit({ kind: "create", draft })} />
      )}
    </VStack>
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
        <VStack gap={2}>
          <Text as="p">
            {notLinked.length === 1 ? "Not linked to this control, because it is not added yet:"
              : "Not linked to these controls, because they are not added yet:"}
          </Text>
          <List aria-label="Controls the draft is not linked to" hasDividers edge="flush">
            {notLinked.map((control) => <ListItem key={control.entryId} label={<Text dir="auto">{control.title}</Text>} />)}
          </List>
        </VStack>
      )}
    </Banner>
  );
}
