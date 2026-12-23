import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { guide, SetupGuideLinks } from "../ui/GuideLinks";
import { EmptyState, Facts, Page, PageFailure, PageHeaderMenu, Region } from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../WorkspaceFeedback";
import { TicketConnectionDrawer } from "./TicketConnectionDrawer";
import { TICKET_PROVIDER_NAMES, ticketFailure } from "./text";
import { removeTicketConnection, ticketConnectionQuery, ticketKeys, type TicketSettings } from "./transport";

/** Both ticket connections are set up in the task sync guide. */
const TICKETS_GUIDE = guide("task-sync");

/**
 * Where tickets opened from failed tests go (page type `connection`, DESIGN.md §4.9): one Linear team or one Jira
 * project, with a key of its own beside the read-only connectors.
 */
export function TicketsPage({ access, tabs }: { access: WorkspaceAccess; tabs: ReactNode }) {
  const { t } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const settings = useQuery(ticketConnectionQuery(access));
  const [overlay, setOverlay] = useState<"connection" | "disconnect">();

  function remember(next: TicketSettings) {
    queryClient.setQueryData(ticketKeys.connection(access), next);
    // Every test page says where its ticket would go.
    void queryClient.invalidateQueries({ queryKey: ticketKeys.tests(access) });
    setOverlay(undefined);
  }

  const disconnect = useMutation({
    mutationFn: () => removeTicketConnection(access),
    onSuccess: (next) => {
      remember(next);
      toast.done(t("tickets.disconnected"));
    },
  });

  if (settings.error instanceof ControlScopeError || isAuthError(settings.error)) {
    return <Page type="connection" actions={null}><PageUnavailable /></Page>;
  }
  if (!settings.data) {
    if (settings.isPending) return <WorkspacePending view="task-sync" />;
    return (
      <PageHostProvider areaTabs={tabs}>
        <Page type="connection" actions={null}>
          <PageFailure kind="load" headingLevel={2} title={t("tickets.couldNotBeLoaded")} onRetry={() => void settings.refetch()} />
        </Page>
      </PageHostProvider>
    );
  }

  const { connection, canChange, openTickets } = settings.data;
  const overlays = (
    <>
      <OverlayPresence value={overlay === "connection" ? settings.data : undefined}>
        {(current) => (
          <TicketConnectionDrawer
            access={access}
            settings={current}
            onSaved={(next) => {
              remember(next);
              toast.done(t("tickets.connectionSaved"));
            }}
            onClose={() => setOverlay(undefined)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={overlay === "disconnect" ? connection : undefined}>
        {(current) => (
          <ConfirmDialog
            onClose={() => setOverlay(undefined)}
            title={t("tickets.disconnectTitle", { name: TICKET_PROVIDER_NAMES[current.provider] })}
            description={openTickets > 0
              ? t("tickets.disconnectWithOpen", { count: openTickets, amount: formatCount(openTickets) })
              : t("tickets.disconnectConsequence")}
            actionLabel={t("taskSync.disconnectAction")}
            isBusy={disconnect.isPending}
            error={disconnect.error ? ticketFailure(disconnect.error, current.provider, "save") : undefined}
            onConfirm={() => disconnect.mutate()}
          />
        )}
      </OverlayPresence>
    </>
  );

  if (!connection) {
    return (
      <PageHostProvider areaTabs={tabs}>
        <Page type="connection" overlays={overlays}>
          <Region title={t("taskSync.connection")} isTitleHidden>
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("tickets.what")}
              action={canChange ? (
                <>
                  <Button label={t("tickets.connect")} variant="primary" onClick={() => setOverlay("connection")} />
                  <SetupGuideLinks isFlush guide={TICKETS_GUIDE} />
                </>
              ) : undefined}
            >
              {t("tickets.notConnected")}
            </EmptyState>
          </Region>
        </Page>
      </PageHostProvider>
    );
  }

  return (
    <PageHostProvider areaTabs={tabs}>
      <Page
        type="connection"
        overlays={overlays}
        notice={connection.readable ? connection.keyRefusedAt && (
          <Banner status="error" role="status" title={t("tickets.keyRefused", { name: TICKET_PROVIDER_NAMES[connection.provider] })}
            description={t("tickets.keyRefusedHint", { place: connection.targetName })} />
        ) : (
          <Banner status="error" role="status" title={t("connectors.aSavedKeyCannotBeRead")} description={t("tickets.enterTheKeyAgain")} />
        )}
        actions={canChange ? (
          <>
            <Button label={t("taskSync.editConnectionAction")} variant="secondary" onClick={() => setOverlay("connection")} />
            <PageHeaderMenu
              label={t("tickets.actions")}
              items={[{
                label: t("taskSync.disconnectAction"), variant: "destructive" as const,
                onClick: () => { disconnect.reset(); setOverlay("disconnect"); },
              }]}
            />
          </>
        ) : null}
        facts={(
          <Facts placement="page">
            <MetadataListItem label={t("tickets.tracker")}>{TICKET_PROVIDER_NAMES[connection.provider]}</MetadataListItem>
            <MetadataListItem label={t(connection.provider === "jira" ? "tickets.site" : "tickets.workspace")}>
              <bdi>{connection.accountName}</bdi>
            </MetadataListItem>
            <MetadataListItem label={t(connection.provider === "jira" ? "tickets.project" : "tickets.team")}>
              <bdi>{connection.targetName}</bdi>
            </MetadataListItem>
            {connection.issueTypeName && (
              <MetadataListItem label={t("tickets.issueType")}><bdi>{connection.issueTypeName}</bdi></MetadataListItem>
            )}
            {connection.accountEmail && (
              <MetadataListItem label={t("tickets.email")}><bdi>{connection.accountEmail}</bdi></MetadataListItem>
            )}
            <MetadataListItem label={t("taskSync.secrets")}>{t("taskSync.secretsSaved")}</MetadataListItem>
            <MetadataListItem label={t("tickets.openTickets")}>{formatCount(openTickets)}</MetadataListItem>
          </Facts>
        )}
      >
        <Region title={t("tickets.howItWorks")}>{t("tickets.what")}</Region>
      </Page>
    </PageHostProvider>
  );
}
