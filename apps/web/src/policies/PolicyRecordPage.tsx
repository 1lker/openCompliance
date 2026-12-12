import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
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
  type PolicyRecordTarget,
} from "./policyRoute";
import type { TemplateDraft } from "./TemplateDrawer";
import type { PolicyDetail } from "./transport";
import { usePolicyRecord } from "./usePolicyRecord";

export default function PolicyRecordPage({
  access,
  sessionKey,
  target,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  sessionKey: string;
  target: PolicyRecordTarget;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const host = usePageHostContext();
  const [initialHandoff] = useState(() => peekPolicyRecordHandoff(sessionKey, target.policyId));
  const [listQuery] = useState(() => peekOpenedPolicyQuery(sessionKey, target.policyId));
  const [templateDraft, setTemplateDraft] = useState<TemplateDraft | undefined>(() => initialHandoff?.templateDraft);
  const vm = usePolicyRecord(access, sessionKey, target.policyId, initialHandoff, onAccessChange);
  const { state } = vm;

  const recordTitle = state.kind === "ready" ? state.detail.policy.title : initialHandoff?.title;
  useOwnPageHeader(true);
  useRecordTitle(state.kind === "missing" ? "Policy not found" : recordTitle);

  useEffect(() => {
    return () => {
      if (viewForPath(window.location.pathname) !== "policies") {
        clearPolicyRecordHandoff(sessionKey, target.policyId ?? undefined);
        clearOpenedPolicy(sessionKey);
      }
    };
  }, [sessionKey, target.policyId]);

  const backHref = hrefForViewSearch(policyListSearch(listQuery));
  const title = recordTitle ?? "Policy";
  const crumbs = (current: string) => (
    <Breadcrumbs label="Policy navigation">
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
        Policies
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (state.kind === "missing") {
    return (
      <Page type="record" title="Policy" breadcrumbs={crumbs("Not found")}>
        <EmptyState
          headingLevel={2}
          title="Policy not found"
          description="It may not exist in this workspace, or you may not have access to it."
          actions={<Link href={backHref} hasUnderline>Back to policies</Link>}
        />
      </Page>
    );
  }

  if (state.kind === "loading") {
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs(recordTitle ?? "Loading")}
          />
          <PageSkeleton kind="record" label="Loading policy" />
        </ContentStack>
      </Page>
    );
  }

  if (state.kind === "error") {
    const receipt = state.receipt;
    return (
      <Page type="record" title={title} breadcrumbs={crumbs(recordTitle ?? "Load error")}>
        <PageFailure
          kind={receipt ? "refresh" : "load"}
          announcement="alert"
          title={receipt ? receipt.message : "Could not load the policy."}
          description={receipt ? "Could not load the current policy. Retry the read to continue." : undefined}
          onRetry={vm.retry}
        />
      </Page>
    );
  }

  if (state.kind === "stale") {
    return (
      <Page type="record" title={title} breadcrumbs={crumbs(recordTitle ?? "Revision changed")}>
        <Banner
          status="warning"
          role="alert"
          title="The policy revision changed."
          description="Load the current policy before continuing."
          endContent={<Button label="Reload current policy" variant="secondary" onClick={vm.retry} />}
        />
      </Page>
    );
  }

  if (state.kind !== "ready") return null;

  return (
    <PolicyRecord
      key={`${state.detail.policy.id}:${state.detail.policy.currentRevision}`}
      detail={state.detail}
      access={access}
      vm={vm}
      breadcrumbs={crumbs(state.detail.policy.title)}
      initialTab={target.tab}
      initialStatus={target.status}
      onAccessChange={onAccessChange}
      onRouteChange={({ tab, status }) => {
        onNavigateSearch(
          policyRecordSearch(state.detail.policy.id, {
            tab,
            status,
            canonicalPath: target.canonicalPath,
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
}: {
  draft: TemplateDraft;
  currentRevision: PolicyDetail["currentRevision"];
  onDismiss: () => void;
}) {
  const { template, notLinked } = draft;
  const remaining = template.placeholders.filter(
    (token) => currentRevision.title.includes(token) || currentRevision.content.includes(token),
  );
  const count = remaining.length;
  if (count === 0 && notLinked.length === 0) return null;
  return (
    <Banner
      status="info"
      collapsible={false}
      isDismissable
      onDismiss={onDismiss}
      title={count > 0
        ? `${count} ${count === 1 ? "placeholder" : "placeholders"} to fill in before you submit this draft.`
        : `This draft is not linked to ${notLinked.length === 1 ? "a control its template names" : "every control its template names"}.`}
      description={count > 0
        ? "Edit the draft and replace each bracketed placeholder. Submitting is refused while one is left."
        : undefined}
    >
      {notLinked.length > 0 && (
        <TightStack>
          <Text as="p">
            {notLinked.length === 1
              ? "Not linked to this control, because it is not added yet:"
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
