import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { missingCharactersRefusal } from "../../pdf-characters/missingCharacters";
import { policyRecordSearch } from "../../policies/policyRoute";
import { policyKeys } from "../../policies/queries";
import { hrefForViewSearch, workspaceHref } from "../../routes/paths";
import { useListSearch } from "../../routes/useListSearch";
import { ApiError, isAuthError, isExampleReadOnlyError } from "../../shared/apiError";
import { DateText } from "../../ui/DateText";
import { useActionToast } from "../../ui/feedback";
import { formatCount } from "../../ui/format";
import { ActionLink, EmptyState, FilterBar, InlineFacts, Notice, Page, PageFailure, Region, RegisterTable, RowSummary } from "../../ui/layout";
import { useRecentlySavedRow } from "../../ui/motion/useRecentlySavedRow";
import { ConfirmDialog } from "../../ui/overlay/Dialogs";
import { stopUnlessDeferred } from "../../ui/overlay/formAuthGuard";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { DividerRowsSkeleton } from "../../ui/states/PageSkeleton";
import { publicTrustCenterKeys } from "../public/queries";
import { trustCenterKeys } from "../queries";
import { loadTrustCenterPolicies, publishTrustCenterPolicy, withdrawTrustCenterPolicy } from "../transport";
import { TrustStatus } from "../TrustStatus";
import type { PublishPolicyInput, TrustCenterPolicy, TrustCenterSettings } from "../types";
import { PublishPolicyDialog, type PublishablePolicy } from "./PublishPolicyDialog";
import { trustCenterHref } from "./route";

/** `policy` is as it was read when the dialog opened: what the person decides on, whatever the list reads since. */
type Task = { kind: "publish" | "withdraw"; policy: TrustCenterPolicy };

function isPublishable(policy: TrustCenterPolicy): policy is PublishablePolicy {
  return policy.inForceRevision !== null;
}

/**
 * DESIGN.md pattern 1: every policy in force as a one-column list row, with what visitors see of it and the one step
 * that changes it. Publishing is a choice made policy by policy; nothing here is public before it.
 */
export default function PoliciesPage({ access, settings, tabs, notice }: {
  access: WorkspaceAccess;
  settings: TrustCenterSettings;
  tabs: ReactNode;
  notice?: ReactNode;
}) {
  const { t } = useTranslation("trust-center");
  const { t: tu } = useTranslation("trust-updates");
  const toast = useActionToast();
  const client = useQueryClient();
  const key = trustCenterKeys.policies(access);
  const query = useQuery({ queryKey: key, queryFn: ({ signal }) => loadTrustCenterPolicies(access, signal) });
  const search = useListSearch(t("policies.search"));
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(search.q);
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");

  const policies = query.data;
  const visible = policies?.filter((policy) => search.matches(policy.title)) ?? [];
  const showUpdates = visible.some((policy) => policy.status !== "not_public");
  const chosen = task?.policy;

  /** What a new revision does to the page; nothing for a policy that is not on it for another reason. */
  function updatesText(policy: TrustCenterPolicy) {
    if (policy.status === "waiting_for_revision" && policy.inForceRevision !== null) {
      return t("policies.updatesWaiting", { value: formatCount(policy.inForceRevision) });
    }
    if (policy.status !== "public") return undefined;
    return t(policy.automaticUpdates ? "policies.updatesAutomatic" : "policies.updatesManual");
  }

  function open(kind: Task["kind"], policy: TrustCenterPolicy) {
    toast.clearFailures();
    setError("");
    setTask({ kind, policy });
  }

  function saved(policy: TrustCenterPolicy, message: string) {
    client.setQueryData<TrustCenterPolicy[]>(key, (current) =>
      current?.map((item) => (item.policyId === policy.policyId ? policy : item)));
    void client.invalidateQueries({ queryKey: key, exact: true });
    void client.invalidateQueries({ queryKey: publicTrustCenterKeys.bySlug(settings.slug), exact: true });
    // The policy register says how each policy is published before a batch puts revisions in force.
    void client.invalidateQueries({ queryKey: policyKeys.lists(access) });
    setTask(undefined);
    setError("");
    markSaved(policy.policyId);
    toast.done(message);
  }

  async function failed(failure: unknown, policyId: string, message: string) {
    if (isExampleReadOnlyError(failure)) return;
    if (isAuthError(failure)) {
      stopUnlessDeferred(() => setTask(undefined));
      return;
    }
    const code = failure instanceof ApiError ? failure.code : undefined;
    if (code !== "revision_changed" && code !== "policy_revision_not_in_force") {
      setError(missingCharactersRefusal(failure) ?? message);
      return;
    }
    await client.invalidateQueries({ queryKey: key, exact: true });
    const current = client.getQueryData<TrustCenterPolicy[]>(key)?.find((policy) => policy.policyId === policyId);
    if (current && isPublishable(current)) {
      // Only now, with the message, does the open dialog move on to the policy as it is.
      setTask((shown) => shown && { ...shown, policy: current });
      setError(t("policies.changed"));
    } else {
      setTask(undefined);
      toast.failed(t("policies.gone"));
    }
  }

  const publish = useMutation({
    mutationFn: ({ policy, input }: { policy: PublishablePolicy; input: PublishPolicyInput }) =>
      publishTrustCenterPolicy(access, policy, input),
    onSuccess: (policy, sent) => saved(policy, t(sent.policy.status === "public" ? "policies.saved" : settings.publicVisible ? "policies.published" : "policies.publishedHidden")),
    onError: (failure, { policy }) => failed(failure, policy.policyId, t("policies.publishFailed")),
  });
  const withdraw = useMutation({
    mutationFn: (policy: TrustCenterPolicy) => withdrawTrustCenterPolicy(access, policy.policyId),
    onSuccess: (policy) => saved(policy, t("policies.withdrawn")),
    onError: (failure, policy) => failed(failure, policy.policyId, t("policies.withdrawFailed")),
  });
  const isBusy = publish.isPending || withdraw.isPending;

  const failure = query.isError ? (
    <PageFailure
      kind={policies ? "refresh" : "load"}
      headingLevel={2}
      title={policies ? t("policies.refreshFailed") : t("policies.loadFailed")}
      loadedAt={query.dataUpdatedAt || undefined}
      isRetrying={query.isFetching}
      onRetry={() => void query.refetch()}
    />
  ) : undefined;
  const hidden = !settings.publicVisible && (
    <Notice
      status="info"
      title={tu("hidden")}
      description={t("policies.hiddenHint")}
      action={<ActionLink href={trustCenterHref({ section: "overview" })} label={tu("overview")} />}
    />
  );

  const column: TableColumn<TrustCenterPolicy> = {
    key: "policy",
    header: t("policies.policy"),
    width: proportional(1),
    renderCell: (policy) => {
      const isListed = policy.status !== "not_public";
      const recordHref = hrefForViewSearch(policyRecordSearch(policy.policyId));
      return (
        <RowSummary
          title={<Link href={recordHref}><bdi>{policy.title}</bdi></Link>}
          status={<TrustStatus kind="trust_center_policy" state={policy.status === "public" && !settings.publicVisible ? "page_hidden" : policy.status} />}
          statusSize="long"
          columns={[
            ...(showUpdates ? [{
              key: "updates",
              size: "short" as const,
              content: isListed && t(policy.automaticUpdates ? "policies.automatic" : "policies.manual"),
            }] : []),
            { key: "revision", size: "short", content: policy.inForceRevision === null ? null : formatCount(policy.inForceRevision) },
            { key: "effective", size: "date", content: policy.effectiveFrom && <DateText value={policy.effectiveFrom} /> },
          ]}
          meta={(
            <InlineFacts
              items={[
                policy.inForceRevision === null ? undefined : t("visitor.revision", { value: formatCount(policy.inForceRevision) }),
                policy.effectiveFrom ? <>{t("policies.effective")} <DateText value={policy.effectiveFrom} /></> : undefined,
                updatesText(policy),
              ]}
            />
          )}
          menu={(
            <MoreMenu
              alignment="end"
              label={t("document.actions", { title: policy.title })}
              items={[
                ...(isPublishable(policy) ? [
                  { label: t(policy.status === "public" ? "policies.edit" : "policies.publish"), onClick: () => open("publish", policy) },
                ] : []),
                { label: t("policies.view"), href: recordHref },
                ...(isListed ? [
                  { label: t("policies.withdraw"), variant: "destructive" as const, onClick: () => open("withdraw", policy) },
                ] : []),
              ]}
            />
          )}
        />
      );
    },
  };

  return (
    <Page
      type="register"
      tabs={tabs}
      notice={failure ?? notice ?? hidden}
      secondaryActions={settings.publicVisible && (
        <ActionLink href={settings.publicUrl} label={tu("viewPublic")} aria-label={tu("openPublicTab")} isExternal />
      )}
      overlays={(
        <>
          <OverlayPresence value={task?.kind === "publish" && chosen && isPublishable(chosen) ? chosen : null}>
            {(policy) => (
              <PublishPolicyDialog
                key={policy.policyId}
                policy={policy}
                isPageHidden={!settings.publicVisible}
                error={error}
                isBusy={isBusy}
                onClose={() => { if (!isBusy) setTask(undefined); }}
                onSubmit={(input) => { setError(""); publish.mutate({ policy, input }); }}
              />
            )}
          </OverlayPresence>
          <OverlayPresence value={task?.kind === "withdraw" && chosen ? chosen : null}>
            {(policy) => (
              <ConfirmDialog
                cancelLabel={t("cancel")}
                isOpen
                title={t("confirm.withdraw", { title: policy.title })}
                description={t(settings.publicVisible ? "policies.withdrawHint" : "policies.withdrawHintHidden")}
                error={error || undefined}
                actionLabel={error ? t("retry") : t("policies.withdraw")}
                isBusy={isBusy}
                onClose={() => { if (!isBusy) setTask(undefined); }}
                onConfirm={() => { setError(""); withdraw.mutate(policy); }}
              />
            )}
          </OverlayPresence>
        </>
      )}
    >
      {!policies && query.isPending && <DividerRowsSkeleton kind="log" rows={3} label={t("policies.loading")} />}
      {policies?.length === 0 && (
        <EmptyState
          variant="first-use"
          headingLevel={2}
          hint={t("policies.emptyHint")}
          action={<ActionLink href={workspaceHref("policies")} label={t("policies.open")} />}
        >
          {t("policies.empty")}
        </EmptyState>
      )}
      {policies && policies.length > 0 && (
        <Region title={t("visitor.policies")} isTitleHidden>
          <FilterBar committedSearch={search.q} count={t("policies.count", { count: visible.length, value: formatCount(visible.length) })}>{search.input}</FilterBar>
          {visible.length === 0 ? <EmptyState variant="no-results" /> : (
            <RegisterTable
              kind="records"
              aria-label={t("visitor.policies")}
              data={visible}
              idKey="policyId"
              columns={[column]}
              factHeaders={[
                ...(showUpdates ? [{ key: "updates", label: t("policies.updates") }] : []),
                { key: "revision", label: t("policies.revision") },
                { key: "effective", label: t("policies.effective") },
                { key: "status", label: t("policies.status") },
              ]}
              isOneColumnList
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
            />
          )}
        </Region>
      )}
    </Page>
  );
}
