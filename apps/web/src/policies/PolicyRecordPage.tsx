import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { hrefForViewSearch, viewForPath } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Page, PageFailure, Rows, TightStack } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  clearOpenedPolicy,
  clearPolicyRecordHandoff,
  peekOpenedPolicyQuery,
  peekPolicyRecordHandoff,
  rememberOpenedPolicy,
} from "./policyHandoff";
import PolicyRecord from "./PolicyRecord";
import {
  policyListSearch,
  policyRecordSearch,
  withPolicyEditor,
  type PolicyRecordEditor,
  type PolicyRecordTarget,
} from "./policyRoute";
import { usePolicyEditorRoute } from "./usePolicyEditorRoute";
import { reachesSection } from "../workspace-session/capabilities";
import type { TemplateDraft } from "./TemplateDrawer";
import type { PolicyDetail } from "./transport";
import { parsePlaceholderFields } from "./templatePlaceholders";
import { usePolicyRecord } from "./usePolicyRecord";
import { RecordNotFound } from "../ui/states";

export default function PolicyRecordPage({
  access,
  sessionKey,
  target,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  sessionKey: string;
  target: PolicyRecordTarget;
  /** The view search the record is open at, which the editor's address is built from. */
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const host = usePageHostContext();
  const [initialHandoff] = useState(() => peekPolicyRecordHandoff(sessionKey, target.policyId));
  const [listQuery] = useState(() => peekOpenedPolicyQuery(sessionKey, target.policyId));
  const [templateDraft, setTemplateDraft] = useState<TemplateDraft | undefined>(() => initialHandoff?.templateDraft);
  const vm = usePolicyRecord(access, sessionKey, target.policyId, initialHandoff, onAccessChange);
  const { state } = vm;

  const recordTitle = state.kind === "ready" ? state.detail.policy.title : initialHandoff?.title;
  useOwnPageHeader(true);
  useRecordTitle(state.kind === "missing" ? t("policies.policyNotFound") : recordTitle);

  useEffect(() => {
    return () => {
      if (viewForPath(window.location.pathname) !== "policies") {
        clearPolicyRecordHandoff(sessionKey, target.policyId ?? undefined);
        clearOpenedPolicy(sessionKey);
      }
    };
  }, [sessionKey, target.policyId]);

  // The editor has an address of its own (`?edit=draft`, `?edit=revision`): Back closes it, a reload and a link open it.
  const openEditor: PolicyRecordEditor | undefined = vm.action === "edit_draft" ? "draft" : vm.action === "revise" ? "revision" : undefined;
  const editable = state.kind === "ready" ? state.detail : undefined;
  usePolicyEditorRoute<PolicyRecordEditor>({
    wanted: target.editor,
    open: openEditor,
    ready: editable !== undefined && vm.canChoose && vm.action === undefined,
    busy: vm.writing,
    allowed: (editor) => {
      if (!editable || !reachesSection(access, "managePolicies")) return false;
      const isDraft = editable.currentRevision.state === "draft";
      return editable.policy.retiredAt === null && (editor === "draft" ? isDraft : !isDraft);
    },
    start: (editor) => vm.start(editor === "draft" ? "edit_draft" : "revise"),
    cancel: vm.cancel,
    navigate: (editor, unwind) => {
      // The address as it stands, with only the editor's name changed: the step stays inside the verified view.
      onNavigateSearch(
        withPolicyEditor(search, editor),
        editor === undefined ? (unwind ? { back: true, settled: true } : { replace: true, settled: true }) : { replace: false, settled: true },
      );
    },
  });

  const backHref = hrefForViewSearch(policyListSearch(listQuery));
  const title = recordTitle ?? t("policies.policy");
  const crumbs = (current: string) => (
    <Breadcrumbs label={t("policies.policyNavigation")}>
      <BreadcrumbItem
        href={backHref}
        onClick={(event) => {
          if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          if (vm.writing) return;
          setTemplateDraft(undefined);
          clearPolicyRecordHandoff(sessionKey, target.policyId ?? undefined);
          if (target.policyId) rememberOpenedPolicy(sessionKey, target.policyId, listQuery);
          onNavigateSearch(policyListSearch(listQuery), { replace: false, settled: true });
        }}
      >
        {t("policies.policies")}
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (state.kind === "missing") {
    return (
      <Page type="record" title={t("policies.policy")} breadcrumbs={crumbs(t("policies.notFound"))}>
        <RecordNotFound title={t("policies.policyNotFound")} back={{ href: backHref, label: t("policies.backToPolicies") }} />
      </Page>
    );
  }

  if (state.kind === "loading") {
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs(recordTitle ?? t("policies.loading"))}
          />
          <PageSkeleton kind="record" label={t("policies.loadingPolicy")} hasOutcome hasTabs />
        </ContentStack>
      </Page>
    );
  }

  if (state.kind === "error") {
    const receipt = state.receipt;
    return (
      <Page type="record" title={title} breadcrumbs={crumbs(recordTitle ?? t("policies.loadError"))}>
        <PageFailure
          kind={receipt ? "refresh" : "load"}
          announcement="alert"
          title={receipt ? receipt.message : t("policies.couldNotLoadThePolicy")}
          description={receipt ? t("policies.currentPolicyFailed") : undefined}
          onRetry={vm.retry}
        />
      </Page>
    );
  }

  if (state.kind === "stale") {
    return (
      <Page type="record" title={title} breadcrumbs={crumbs(recordTitle ?? t("policies.revisionChanged"))}>
        <Banner
          status="warning"
          role="alert"
          title={t("policies.thePolicyRevisionChanged")}
          description={t("policies.loadTheCurrentPolicyBeforeContinuing")}
          endContent={<Button label={t("policies.reloadCurrentPolicy")} variant="secondary" onClick={vm.retry} />}
        />
      </Page>
    );
  }

  if (state.kind !== "ready") return null;

  return (
    <PolicyRecord
      // Not by revision: a newer one can arrive under an open form, which must keep what was typed.
      key={state.detail.policy.id}
      detail={state.detail}
      access={access}
      vm={vm}
      breadcrumbs={crumbs(state.detail.policy.title)}
      initialTab={target.tab}
      initialStatus={target.status}
      onAccessChange={onAccessChange}
      onEdit={(editor) => {
        onNavigateSearch(withPolicyEditor(search, editor), { replace: false, settled: true });
      }}
      onRouteChange={({ tab, status }) => {
        onNavigateSearch(
          policyRecordSearch(state.detail.policy.id, {
            tab,
            status,
            canonicalPath: target.canonicalPath,
            editor: target.editor,
          }),
          { replace: true, settled: true },
        );
      }}
      notice={templateDraft && startsFrom(templateDraft, state.detail)
        ? (
          <TemplateDraftNotice
            draft={templateDraft}
            currentRevision={state.detail.currentRevision}
            onDismiss={() => setTemplateDraft(undefined)}
            onEditDraft={reachesSection(access, "managePolicies") && state.detail.policy.retiredAt === null
              ? () => onNavigateSearch(withPolicyEditor(search, "draft"), { replace: false, settled: true })
              : undefined}
          />
        )
        : undefined}
    />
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
function TemplateDraftNotice({
  draft,
  currentRevision,
  onDismiss,
  onEditDraft,
}: {
  draft: TemplateDraft;
  currentRevision: PolicyDetail["currentRevision"];
  onDismiss: () => void;
  onEditDraft?: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { template, notLinked } = draft;
  const remaining = template.placeholders.filter(
    (token) => [currentRevision.title, currentRevision.content, currentRevision.secondText?.title, currentRevision.secondText?.content]
      .some((text) => text?.includes(token)),
  );
  // One field of the template form can stand for two spellings of a placeholder; the notice counts the fields.
  const count = parsePlaceholderFields(remaining).length;
  if (count === 0 && notLinked.length === 0) return null;
  return (
    <Banner
      status="info"
      collapsible={false}
      isDismissable
      onDismiss={onDismiss}
      title={count > 0
        ? t("policies.remainingPlaceholders", { count, value: formatInlineCount(count) })
        : t("policies.templateControlsMissing", { count: notLinked.length })}
      description={count > 0
        ? t("policies.replacePlaceholdersHint")
        : undefined}
      endContent={count > 0 && onEditDraft
        ? <Button label={t("policies.editDraft")} variant="secondary" onClick={onEditDraft} />
        : undefined}
    >
      {notLinked.length > 0 && (
        <TightStack>
          <Text as="p">
            {t("policies.notLinkedReason", { count: notLinked.length })}
          </Text>
          <Rows aria-label={t("policies.controlsTheDraftIsNotLinkedTo")}>
            {notLinked.map((control) => <ListItem key={control.entryId} label={<Text dir="auto">{control.title}</Text>} />)}
          </Rows>
        </TightStack>
      )}
    </Banner>
  );
}
