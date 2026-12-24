import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorText } from "../connectors/connectorText";
import { workspaceHref } from "../routes/paths";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { ControlScopeError } from "../controls/transport";
import { TicketsPage } from "../test-tickets/TicketsPage";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import {
  EmptyState, Facts, InlineFacts, ListRow, Page, PageFailure, PageHeaderMenu, Region, RowHoverActions, Rows, ViewTabs,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { guide, SetupGuideLinks } from "../ui/GuideLinks";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { AddPersonDialog, ConnectionDrawer, LinkRecordDialog, type ConnectionValues } from "./TaskSyncOverlays";
import {
  removeTaskSync, savedOf, saveTaskSync, TASK_SYNC_PROVIDERS, taskSyncKeys, taskSyncSettingsQuery,
  type TaskSyncMappedUser, type TaskSyncProvider, type TaskSyncSave, type TaskSyncSettings,
} from "./transport";

/** The task sync guide: the tracker apps and Slack commands, set up in the app. */
const TASK_SYNC_GUIDE = guide("task-sync");

/** The tab for tickets opened from failed tests, beside the providers. */
const TICKETS_TAB = "tickets";

/** The provider's name, as people say it. Slack takes commands only, so its tab says so. */
export function taskSyncProviderName(provider: TaskSyncProvider): string {
  return connectorText(`taskSync.provider.${provider}`);
}

function parseProvider(search: string): TaskSyncProvider {
  const value = new URLSearchParams(search).get("provider");
  return TASK_SYNC_PROVIDERS.find((provider) => provider === value) ?? "linear";
}

/** What a refused save says, by the server's error code. */
function failureMessage(failure: unknown): string {
  switch (apiErrorCode(failure)) {
    case "connector_setting_set_by_environment":
      return connectorText("taskSync.setByTheServerFile");
    case "encryption_not_configured":
      return connectorText("connectors.theServerHasNoEncryptionSecretSo");
    case "connector_unavailable":
      return connectorText("connectors.thisServerDoesNotConnectRealAccounts");
    case "invalid_request":
      return connectorText("taskSync.aValueIsMissingOrAlreadyUsed");
    default:
      return connectorText("taskSync.theChangeWasNotSaved");
  }
}

type Overlay =
  | { kind: "connection" }
  | { kind: "person" }
  | { kind: "link" }
  | { kind: "disconnect" };

function PeopleRows({ name, users, canChange, busy, onRemove }: {
  name: string;
  users: readonly TaskSyncMappedUser[];
  canChange: boolean;
  busy: boolean;
  onRemove: (remote: string) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Rows aria-label={t("taskSync.people")}>
      {users.map((user) => (
        <ListRow
          key={user.remote}
          title={<Person person={user.member} inline />}
          meta={<InlineFacts separator="space" items={[<Identifier key="id" value={user.remote} label={t("taskSync.userId", { name })} />]} />}
          menu={canChange ? (
            <RowHoverActions isBusy={busy}>
              <MoreMenu
                label={t("providers.common.actionsFor", { v0: user.member.displayName || user.member.id })}
                alignment="end"
                isDisabled={busy}
                items={[{ label: t("taskSync.removePerson"), variant: "destructive" as const, onClick: () => onRemove(user.remote) }]}
              />
            </RowHoverActions>
          ) : undefined}
        />
      ))}
    </Rows>
  );
}

/** The page's tabs: the three two-way connections, then tickets, which go one way and have their own key. */
function TaskSyncTabs({ current, onNavigateSearch }: {
  current: TaskSyncProvider | typeof TICKETS_TAB;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <ViewTabs
      label={t("taskSync.title")}
      tabs={[...TASK_SYNC_PROVIDERS, TICKETS_TAB].map((id) => ({
        id,
        label: t(`taskSync.tab.${id}`),
        href: workspaceHref("task-sync", id === "linear" ? {} : { provider: id }),
      }))}
      currentId={current}
      onSelect={(id) => onNavigateSearch(id === "linear" ? "?view=task-sync" : `?view=task-sync&provider=${id}`)}
    />
  );
}

type TaskSyncPageProps = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Tickets have their own connection and read, so their tab stays usable when task sync is not. */
export default function TaskSyncPage(props: TaskSyncPageProps) {
  if (new URLSearchParams(props.search).get("provider") !== TICKETS_TAB) return <ProviderPage {...props} />;
  return (
    <TicketsPage access={props.access}
      tabs={<TaskSyncTabs current={TICKETS_TAB} onNavigateSearch={props.onNavigateSearch} />} />
  );
}

/**
 * Task sync (page type `connection`, DESIGN.md §4.9): an administrator connects Linear or Asana so the owner and the
 * completion of linked tasks and corrective actions stay the same in both systems, and Slack so people can read and
 * finish their work with a command. Until now this was a JSON file on the server; a server that still names that file
 * shows its set-up here read-only.
 */
function ProviderPage({ access, search, onNavigateSearch, onAccessChange }: TaskSyncPageProps) {
  const { t } = useTranslation("evidence-connectors");
  const provider = parseProvider(search);
  const name = taskSyncProviderName(provider);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const settings = useQuery(taskSyncSettingsQuery(access));
  const [overlay, setOverlay] = useState<Overlay>();
  const [error, setError] = useState("");

  function open(next: Overlay) {
    setError("");
    setOverlay(next);
  }

  const remember = (next: TaskSyncSettings) => queryClient.setQueryData(taskSyncKeys.settings(access), next);
  const save = useMutation({
    mutationFn: (next: TaskSyncSave) => saveTaskSync(access, provider, next),
    onSuccess: remember,
  });
  const disconnect = useMutation({
    mutationFn: () => removeTaskSync(access, provider),
    onSuccess: remember,
  });
  const busy = save.isPending || disconnect.isPending;

  const denied = settings.error instanceof ControlScopeError || isAuthError(settings.error);
  const tabs = <TaskSyncTabs current={provider} onNavigateSearch={onNavigateSearch} />;

  if (denied) {
    return <Page type="connection" actions={null}><PageUnavailable /></Page>;
  }
  if (!settings.data && settings.isPending) return <WorkspacePending view="task-sync" />;
  if (!settings.data) {
    return (
      <Page type="connection" actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("taskSync.couldNotBeLoaded")}
          onRetry={() => void settings.refetch()}
        />
      </Page>
    );
  }

  const state = settings.data;
  const current = state[provider];
  const tracker = provider === "slack" ? undefined : state[provider];
  const canChange = state.canChange;
  const base = savedOf(state, provider);

  /** Sends the provider's whole set-up with one part changed; the secrets stay as saved. */
  async function change(next: TaskSyncSave, done: string, closes = true) {
    setError("");
    try {
      await save.mutateAsync(next);
      if (closes) setOverlay(undefined);
      toast.done(done);
    } catch (failure) {
      if (overlay) setError(failureMessage(failure));
      else toast.failed(failureMessage(failure));
    }
  }

  function saveConnection(values: ConnectionValues) {
    void change(
      { ...base, ...values, users: base?.users ?? [] },
      current ? t("taskSync.connectionSaved", { name }) : t("taskSync.connected", { name }),
    );
  }

  async function confirmDisconnect() {
    setError("");
    try {
      await disconnect.mutateAsync();
      setOverlay(undefined);
      toast.done(t("taskSync.disconnected", { name }));
    } catch (failure) {
      setError(failureMessage(failure));
    }
  }

  const users = current?.users ?? [];
  const plainUsers = users.map((user) => ({ remote: user.remote, memberId: user.member.id }));
  const links = tracker?.links ?? [];

  const overlays = (
    <>
      {overlay?.kind === "connection" && (
        <ConnectionDrawer
          provider={provider}
          name={name}
          settings={state}
          busy={busy}
          error={error}
          onSave={saveConnection}
          onClose={() => setOverlay(undefined)}
        />
      )}
      <OverlayPresence value={overlay?.kind === "person" && base ? base : undefined}>
        {(saved) => (
          <AddPersonDialog
            access={access}
            name={name}
            mapped={saved.users}
            busy={busy}
            error={error}
            onAdd={(user) => void change({ ...saved, users: [...saved.users, user] }, t("taskSync.personAdded"))}
            onClose={() => setOverlay(undefined)}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={overlay?.kind === "link" && base ? base : undefined}>
        {(saved) => (
          <LinkRecordDialog
            name={name}
            linkable={state.linkable}
            linked={saved.links ?? []}
            busy={busy}
            error={error}
            onLink={(link) => void change({ ...saved, links: [...(saved.links ?? []), link] }, t("taskSync.recordLinked"))}
            onClose={() => setOverlay(undefined)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={overlay?.kind === "disconnect" ? overlay : undefined}>
        {() => (
          <ConfirmDialog
            onClose={() => setOverlay(undefined)}
            title={t("taskSync.disconnect", { name })}
            description={t(provider === "slack" ? "taskSync.disconnectSlackConsequence" : "taskSync.disconnectConsequence", { name })}
            actionLabel={t("taskSync.disconnectAction")}
            isBusy={busy}
            error={error || undefined}
            onConfirm={() => void confirmDisconnect()}
          />
        )}
      </OverlayPresence>
    </>
  );

  const notice = (
    <>
      {state.source === "file" && (
        <Banner
          status="info"
          role="status"
          title={t("taskSync.setByTheServerFile")}
          description={t("taskSync.setByTheServerFileDetail")}
        />
      )}
      {current && !current.readable && (
        <Banner
          status="error"
          role="status"
          title={t("connectors.aSavedKeyCannotBeRead")}
          description={t("taskSync.enterTheSecretsAgain", { name })}
        />
      )}
    </>
  );

  if (!current) {
    return (
      <PageHostProvider areaTabs={tabs}>
      <Page type="connection" notice={notice} overlays={overlays}>
        <Region title={t("taskSync.connection")} isTitleHidden>
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t(`taskSync.what.${provider}`)}
            action={canChange ? (
              <>
                <Button
                  label={t("taskSync.connect", { name })}
                  variant="primary"
                  onClick={() => open({ kind: "connection" })}
                />
                <SetupGuideLinks isFlush guide={TASK_SYNC_GUIDE} />
              </>
            ) : undefined}
          >
            {t("taskSync.notConnected", { name })}
          </EmptyState>
        </Region>
      </Page>
      </PageHostProvider>
    );
  }

  const deliveryUrl = `${window.location.origin}/api/task-sync/${provider}`;
  const facts = (
    <Facts placement="page">
      <MetadataListItem label={t(provider === "slack" ? "taskSync.requestUrl" : "taskSync.webhookUrl")}>
        <Identifier value={deliveryUrl} label={t(provider === "slack" ? "taskSync.requestUrl" : "taskSync.webhookUrl")} isWhole />
      </MetadataListItem>
      {state.slack && provider === "slack" && (
        <MetadataListItem label={t("taskSync.teamId")}>
          <Identifier value={state.slack.team} label={t("taskSync.teamId")} />
        </MetadataListItem>
      )}
      {tracker?.openState && (
        <MetadataListItem label={t("taskSync.openState")}>
          <Identifier value={tracker.openState} label={t("taskSync.openState")} />
        </MetadataListItem>
      )}
      {tracker?.doneState && (
        <MetadataListItem label={t("taskSync.doneState")}>
          <Identifier value={tracker.doneState} label={t("taskSync.doneState")} />
        </MetadataListItem>
      )}
      <MetadataListItem label={t("taskSync.secrets")}>
        {t("taskSync.secretsSaved")}
      </MetadataListItem>
    </Facts>
  );

  return (
    <PageHostProvider areaTabs={tabs}>
    <Page
      type="connection"
      notice={notice}
      facts={facts}
      overlays={overlays}
      actions={canChange ? (
        <>
          <Button label={t("taskSync.editConnectionAction")} variant="secondary" isDisabled={busy} onClick={() => open({ kind: "connection" })} />
          <PageHeaderMenu
            label={t("taskSync.actions", { name })}
            items={[{ label: t("taskSync.disconnect", { name }), variant: "destructive" as const, isDisabled: busy, onClick: () => open({ kind: "disconnect" }) }]}
          />
        </>
      ) : null}
    >
      <Region
        title={t("taskSync.people")}
        meta={users.length > 0 ? t("taskSync.peopleCount", { count: users.length, amount: formatCount(users.length) }) : undefined}
        actions={canChange && users.length > 0 ? (
          <Button label={t("taskSync.addPerson")} variant="secondary" isDisabled={busy} onClick={() => open({ kind: "person" })} />
        ) : undefined}
      >
        {users.length === 0 ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t(provider === "slack" ? "taskSync.noPeopleHintSlack" : "taskSync.noPeopleHint", { name })}
            action={canChange ? (
              <Button label={t("taskSync.addPerson")} variant="secondary" isDisabled={busy} onClick={() => open({ kind: "person" })} />
            ) : undefined}
          >
            {t("taskSync.noPeople")}
          </EmptyState>
        ) : (
          <PeopleRows
            name={name}
            users={users}
            canChange={canChange}
            busy={busy}
            onRemove={(remote) => {
              if (!base) return;
              void change({ ...base, users: plainUsers.filter((user) => user.remote !== remote) }, t("taskSync.personRemoved"), false);
            }}
          />
        )}
      </Region>

      {tracker && (
        <Region
          title={t("taskSync.linkedRecords")}
          meta={links.length > 0 ? t("taskSync.linkCount", { count: links.length, amount: formatCount(links.length) }) : undefined}
          actions={canChange && links.length > 0 ? (
            <Button label={t("taskSync.linkRecord")} variant="secondary" isDisabled={busy} onClick={() => open({ kind: "link" })} />
          ) : undefined}
        >
          {links.length === 0 ? (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("taskSync.noLinksHint", { name })}
              action={canChange ? (
                <Button label={t("taskSync.linkRecord")} variant="secondary" isDisabled={busy} onClick={() => open({ kind: "link" })} />
              ) : undefined}
            >
              {t("taskSync.noLinks")}
            </EmptyState>
          ) : (
            <Rows aria-label={t("taskSync.linkedRecords")}>
              {links.map((link) => (
                <ListRow
                  key={link.remote}
                  title={link.title ?? <Text color="secondary">{t("taskSync.recordGone")}</Text>}
                  status={<LifecycleText kind="task_sync_link" state={link.state} size="supporting" />}
                  meta={(
                    <InlineFacts
                      separator="space"
                      items={[
                        t(`taskSync.kind.${link.kind}`),
                        <Identifier key="remote" value={link.remote} label={t("taskSync.remoteId", { name })} />,
                      ]}
                    />
                  )}
                  menu={canChange ? (
                    <RowHoverActions isBusy={busy}>
                      <MoreMenu
                        label={t("providers.common.actionsFor", { v0: link.title ?? link.remote })}
                        alignment="end"
                        isDisabled={busy}
                        items={[{
                          label: t("taskSync.removeLink"),
                          variant: "destructive" as const,
                          onClick: () => {
                            if (!base) return;
                            void change({ ...base, links: (base.links ?? []).filter((item) => item.remote !== link.remote) }, t("taskSync.linkRemoved"), false);
                          },
                        }]}
                      />
                    </RowHoverActions>
                  ) : undefined}
                />
              ))}
            </Rows>
          )}
        </Region>
      )}
    </Page>
    </PageHostProvider>
  );
}
