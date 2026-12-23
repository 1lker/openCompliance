import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, TightStack } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { TICKET_PROVIDER_NAMES, ticketFailure } from "./text";
import { TicketDrawer } from "./TicketDrawer";
import { readTicketDraft, testTicketQuery, type TicketDraft } from "./transport";

/** A status older than this is shown with the time it was read: the server reads it every 15 minutes. */
const STATUS_STALE_MS = 60 * 60 * 1000;

function useTestTicket(access: WorkspaceAccess, ruleId: string) {
  return useQuery({
    ...testTicketQuery(access, ruleId),
    enabled: access.role === "operator" && access.workspaceId !== "demo" && reachesSection(access, "testTicket"),
  }).data;
}

/** Whether a ticket was ever opened from the test, for a caller that labels the line. */
export function useHasTicket(access: WorkspaceAccess, ruleId: string): boolean {
  return Boolean(useTestTicket(access, ruleId)?.ticket);
}

/** The latest ticket opened from a test: its link, its status in the tracker, and who opened it. */
export function TestTicketLine({ access, ruleId, failing }: {
  access: WorkspaceAccess;
  ruleId: string;
  failing: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const ticket = useTestTicket(access, ruleId)?.ticket;
  if (!ticket) return null;
  // The tracker did not answer, or is no longer connected: what stands here is the last answer, not the state now.
  const lastRead = ticket.statusReadAt && Date.now() - Date.parse(ticket.statusReadAt) > STATUS_STALE_MS ? ticket.statusReadAt : undefined;
  const facts = (
    <InlineFacts
      separator="space"
      items={[
        // A ticket whose creation was never answered has no link; the state beside the tracker's name says so.
        ticket.url
          ? <TextLink key="key" href={ticket.url} isExternalLink><bdi>{ticket.key}</bdi></TextLink>
          : <Text key="key" type="body">{TICKET_PROVIDER_NAMES[ticket.provider]}</Text>,
        <LifecycleText key="state" kind="test_ticket" state={ticket.state} size="supporting" />,
        // The tracker's own name for the status says more than open or closed, while it is still read.
        ...(ticket.statusName && ticket.state !== "removed" && ticket.state !== "not_visible" ? [<Text key="status" type="supporting"><bdi>{ticket.statusName}</bdi></Text>] : []),
        ...(lastRead ? [<Text key="read" type="supporting" color="secondary">{t("tickets.statusLastRead")} <DateText value={lastRead} withTime /></Text>] : []),
        <Person key="person" person={ticket.openedBy} secondary={<DateText value={ticket.openedAt} />} inline />,
      ]}
    />
  );
  if (ticket.state !== "closed" || !failing) return facts;
  return (
    <TightStack>
      {facts}
      <Text type="supporting" color="secondary">{t("tickets.closedStillFailing")}</Text>
    </TightStack>
  );
}

/**
 * Opening a ticket from a failed test (issue #2016): the button, and the drawer it opens. There is no button while the
 * last ticket is open, while the test does not fail, or where the member may not open one; an administrator without a
 * connected tracker gets the way to connect it. A page header lays out only real buttons, so it takes the two apart.
 */
export function useOpenTicket({ access, ruleId, failing, custom = false }: {
  access: WorkspaceAccess;
  ruleId: string;
  failing: boolean;
  /** The test is a custom rule, which has its own page. */
  custom?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const view = useTestTicket(access, ruleId);
  const [draft, setDraft] = useState<TicketDraft>();
  const prepare = useMutation({
    mutationFn: () => readTicketDraft(access, ruleId),
    onSuccess: setDraft,
    onError: (failure) => toast.failed(ticketFailure(failure, view?.destination?.provider ?? "linear", "save")),
  });

  const drawer = (
    <OverlayPresence value={draft}>
      {(prepared) => (
        <TicketDrawer access={access} ruleId={ruleId} custom={custom} draft={prepared} last={view?.ticket ?? null}
          onClose={() => setDraft(undefined)} />
      )}
    </OverlayPresence>
  );
  if (!view?.canConnect || !failing || view.ticket?.state === "open") return { drawer };
  if (!view.destination) {
    return lacksViewCapability(access, "task-sync") ? { drawer } : {
      drawer,
      button: <Button variant="secondary" label={t("tickets.setUp")} href={workspaceHref("task-sync", { provider: "tickets" })} />,
    };
  }
  if (!reachesSection(access, "openTicket")) return { drawer };
  return {
    drawer,
    button: (
      <Button variant="secondary" label={t("tickets.open")} isLoading={prepare.isPending} onClick={() => prepare.mutate()} />
    ),
  };
}

/** `useOpenTicket` where a result's actions stand. */
export function OpenTicketAction(props: { access: WorkspaceAccess; ruleId: string; failing: boolean }) {
  const { button, drawer } = useOpenTicket(props);
  return <>{button}{drawer}</>;
}
