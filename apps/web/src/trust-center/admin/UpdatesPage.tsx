import { useListSearch } from "../../routes/useListSearch";
import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { usePagedRecordsQuery } from "../../data/usePagedRecordsQuery";
import { PageUnavailable } from "../../routes/ViewUnavailable";
import { ApiError, isAuthError, isExampleReadOnlyError } from "../../shared/apiError";
import { useActionToast } from "../../ui/feedback";
import { formatCount } from "../../ui/format";
import { ActionLink, Actions, EmptyState, FilterBar, Notice, Page, PageFailure, Region } from "../../ui/layout";
import { NotSetUp } from "../../ui/NotSetUp";
import { stopUnlessDeferred } from "../../ui/overlay/formAuthGuard";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { DividerRowsSkeleton } from "../../ui/states/PageSkeleton";
import { publicTrustCenterKeys } from "../public/queries";
import { trustCenterKeys } from "../queries";
import { loadTrustCenterUpdates, publishTrustCenterUpdate, type UpdateFeedPage } from "../transport";
import type { PublishUpdateInput, TrustCenterSettings } from "../types";
import { UpdateTimeline } from "../UpdateTimeline";
import PublishUpdateDrawer from "./PublishUpdateDrawer";
import { trustCenterHref } from "./route";

/** A newest-first publication history. Only this tab reads the update feed and subscriber count. */
export default function UpdatesPage({ access, settings, tabs, notice }: {
  access: WorkspaceAccess;
  settings: TrustCenterSettings;
  tabs: ReactNode;
  notice?: ReactNode;
}) {
  const { t } = useTranslation("trust-updates");
  const toast = useActionToast();
  const [composing, setComposing] = useState(false);
  const client = useQueryClient();
  const key = trustCenterKeys.updates(access);
  const feed = usePagedRecordsQuery(key, (before, signal) => loadTrustCenterUpdates(access, before, signal));
  const { page } = feed;
  const search = useListSearch(t("searchUpdates"));
  const visible = page?.items.filter((update) => search.matches(update.title, update.body)) ?? [];
  const audience = page && client.getQueryData<InfiniteData<UpdateFeedPage>>(key)?.pages.at(-1);
  const publish = useMutation({
    mutationFn: (input: PublishUpdateInput) => publishTrustCenterUpdate(access, input),
    onSuccess: (update) => {
      feed.remember(update);
      void client.invalidateQueries({ queryKey: key, exact: true });
      void client.invalidateQueries({ queryKey: publicTrustCenterKeys.bySlug(settings.slug), exact: true });
      setComposing(false);
      toast.done(t("published"));
    },
    onError: (error) => {
      if (isExampleReadOnlyError(error)) return;
      if (isAuthError(error)) stopUnlessDeferred(() => feed.rejectScope(error));
      else if (error instanceof ApiError && error.status === 409) {
        void client.invalidateQueries({ queryKey: trustCenterKeys.overview(access), exact: true });
        void client.invalidateQueries({ queryKey: key, exact: true });
      } else feed.rejectScope(error);
    },
  });

  if (feed.status === "unavailable") return <Page type="register"><PageUnavailable /></Page>;

  const publicPage = settings.publicVisible && (
    <ActionLink href={settings.publicUrl} label={t("viewPublic")} aria-label={t("openPublicTab")} isExternal />
  );
  const count = audience?.subscriberCount ?? 0;
  const failure = feed.status === "error" ? (
    <PageFailure
      kind={page ? "refresh" : "load"}
      title={page ? t("refreshFailed") : t("loadFailed")}
      loadedAt={feed.loadedAt}
      isRetrying={feed.busy}
      onRetry={() => feed.load()}
    />
  ) : undefined;
  const hidden = !settings.publicVisible && (
    <Notice
      status="info"
      title={t("hidden")}
      description={t("makeVisible")}
      action={<ActionLink href={trustCenterHref({ section: "overview" })} label={t("overview")} />}
    />
  );

  return (
    <Page
      type="register"
      tabs={tabs}
      notice={failure ?? notice ?? hidden}
      primaryAction={settings.publicVisible && audience && (
        <Button data-create-action="true"
          label={t("create")}
          variant="primary"
          onClick={() => { publish.reset(); setComposing(true); }}
        />
      )}
      overlays={(
        <OverlayPresence value={composing && audience}>
          {(current) => (
            <PublishUpdateDrawer
              settings={settings}
              emailEnabled={current.emailEnabled}
              busy={publish.isPending}
              error={publish.error}
              onSubmit={publish.mutate}
              onClose={() => setComposing(false)}
            />
          )}
        </OverlayPresence>
      )}
    >
      <FilterBar committedSearch={search.q}>{search.input}</FilterBar>
      {!page && feed.status === "loading" && <DividerRowsSkeleton kind="log" rows={3} label={t("loading")} />}
      {page && page.items.length === 0 && (
        <EmptyState
          variant="first-use"
          headingLevel={2}
          hint={settings.publicVisible ? t("hint") : undefined}
          action={publicPage}
        >
          {t("empty")}
        </EmptyState>
      )}
      {page && page.items.length > 0 && (
        <Region
          title={t("history")}
          meta={count > 0 ? t("subscribers", { count, total: formatCount(count) }) : undefined}
          actions={publicPage}
        >
          {visible.length > 0
            ? <UpdateTimeline updates={visible} label={t("history")} withTime />
            : <EmptyState variant="no-results" />}
          {page.nextBefore && (
            <Actions>
              <Button
                variant="secondary"
                label={t("older")}
                isLoading={feed.status === "loading"}
                isDisabled={feed.busy}
                onClick={() => feed.load(page.nextBefore)}
              />
            </Actions>
          )}
        </Region>
      )}
      {settings.publicVisible && audience && !audience.emailEnabled && (
        <NotSetUp
          access={access}
          capability={t("email")}
          consequence={t("emailUnavailable")}
          inSetupCheck={false}
          operatorAdvice={t("emailSetup")}
          headingLevel={2}
        />
      )}
    </Page>
  );
}
