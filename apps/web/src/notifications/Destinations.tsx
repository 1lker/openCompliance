import { useListSearch } from "../routes/useListSearch";
import { recordLabels } from "./recordLabels";
import { Trans, useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { FormSection } from "../ui/forms/FormSection";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  EmptyState,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
  RowHoverActions,
  SecretCard,
} from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { NotSetUp } from "../ui/NotSetUp";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { ConfirmDialog, InfoDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { serverCapabilityGuideHref } from "../server-setup/ServerCapabilityNotSetUp";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import {
  createDestination,
  recordEvents,
  type RecordEvent,
  type DestinationChange,
  type DestinationInput,
  destinationEvents,
  destinationKinds,
  removeDestination,
  rotateDestinationSecret,
  testDestination,
  updateDestination,
  type Destination,
  type DestinationEvent,
  type DestinationHealth,
  type DestinationKind,
} from "./transport";
import { SecretField } from "../ui/forms/SecretField";

const t = i18n.getFixedT(null, "shell-home");

const kindText: Record<DestinationKind, { label: string; address: string; hint: string; placeholder: string }> = {
  slack: {
    get label() { return t("nav.slack"); },
    get address() { return t("destinations.slackUrl"); },
    get hint() { return t("destinations.slackHelp"); },
    get placeholder() { return t("destinations.slackExample"); },
  },
  teams: {
    get label() { return t("notifications.microsoftTeams"); },
    get address() { return t("destinations.workflowUrl"); },
    get hint() { return t("destinations.teamsHelp"); },
    get placeholder() { return t("destinations.urlExample"); },
  },
  webhook: {
    get label() { return t("destinations.signedWebhook"); },
    get address() { return t("destinations.endpoint"); },
    get hint() { return t("destinations.webhookHelp"); },
    get placeholder() { return t("destinations.urlExample"); },
  },
};

/** What a destination can receive, in the workspace's words (a destination is a channel, not a member). */
const eventText: Record<DestinationEvent, { label: string; description: string }> = {
  failed_checks: { get label() { return t("home.failedChecks"); }, get description() { return t("notifications.checksThatFailedOneMessageFor"); } },
  connector_health: { get label() { return t("notifications.connectorHealth"); }, get description() { return t("notifications.connectorHelp"); } },
  assignments: { get label() { return t("notifications.assignedWork"); }, get description() { return t("destinations.assignmentsHelp"); } },
  approvals: { get label() { return t("notifications.approvals"); }, get description() { return t("destinations.approvalsHelp"); } },
  due_reminders: { get label() { return t("notifications.reminders"); }, get description() { return t("destinations.dueHelp"); } },
  auditor_follow_ups: { get label() { return t("home.auditorFollowUps"); }, get description() { return t("notifications.followUpsHelp"); } },
  engagement_access: { get label() { return t("notifications.auditAccess"); }, get description() { return t("destinations.accessHelp"); } },
  work_digest: { get label() { return t("notifications.digest"); }, get description() { return t("destinations.digestHelp"); } },
};

/** The events a new destination starts with: the two a shared channel is usually for. */
const DEFAULT_EVENTS: DestinationEvent[] = ["failed_checks", "connector_health"];

function eventsSummary({ events, recordEvents: records, kind }: Destination): string {
  if (events.length + records.length === 0) return t("destinations.noEvents");
  if (events.length === destinationEvents.length && (kind !== "webhook" || records.length === recordEvents.length)) return t("destinations.allEvents");
  const labels = destinationEvents.filter((event) => events.includes(event)).map((event) => eventText[event].label);
  labels.push(...recordEvents.filter((event) => records.includes(event)).map((event) => recordLabels[event]));
  return labels.length <= 2 ? labels.join(", ") : t("destinations.more", { labels: labels.slice(0, 2).join(", "), count: labels.length - 2, value: formatCount(labels.length - 2) });
}

function DestinationStatus({ destination }: { destination: Destination }) {
  const health = destination.health as DestinationHealth;
  const detail = destination.lastAttemptAt
    ? <>{destination.lastStatus === "sent" ? t("destinations.lastSent") : t("destinations.lastTried")} <DateText value={destination.lastAttemptAt} withTime /></>
    : health === "paused" ? undefined : t("notifications.noMessagesYetLabel");
  if (health === "paused") return <StatusMark form="plain" label={t("destinations.paused")} detail={detail} />;
  return (
    <ConnectorHealthText
      state={health === "delivery_failed" ? "failing" : health === "needs_attention" ? "degraded" : "verified"}
      reason={detail}
    />
  );
}

/** What a refused save says, by the server's error code. */
function saveFailure(error: unknown): string {
  switch (apiErrorCode(error)) {
    case "retired_teams_webhook":
      return t("destinations.retired");
    case "invalid_endpoint_url":
      return t("destinations.publicUrl");
    case "encryption_not_configured":
      return t("destinations.secretRequired");
    case "invalid_request":
      return t("destinations.invalid");
    default:
      return t("destinations.saveFailed");
  }
}

type FormTarget = { kind: "add" } | { kind: "edit"; destination: Destination };

function DestinationDrawer({ target, busy, error, onClose, onAdd, onSave }: {
  target: FormTarget;
  busy: boolean;
  error: string;
  onClose: () => void;
  onAdd: (input: DestinationInput) => void;
  onSave: (destination: Destination, change: DestinationChange) => void;
}) {
  const editing = target.kind === "edit" ? target.destination : null;
  const [kind, setKind] = useState<DestinationKind>(editing?.kind ?? "slack");
  const [name, setName] = useState(editing?.name ?? "");
  const [url, setUrl] = useState("");
  const [selected, setSelected] = useState<RecordEvent[]>(() => recordEvents.filter((event) => editing?.recordEvents.includes(event)));
  const records = kind === "webhook" ? selected : [];
  const recordsChanged = editing
    ? records.length !== editing.recordEvents.length || records.some((event) => !editing.recordEvents.includes(event))
    : records.length > 0;
  const [events, setEvents] = useState<DestinationEvent[]>(editing ? [...editing.events] : DEFAULT_EVENTS);
  const [submitted, setSubmitted] = useState(false);

  const trimmedName = name.trim();
  const trimmedUrl = url.trim();
  const nameProblem = !trimmedName || [...trimmedName].length > TITLE_MAX ? t("destinations.nameLimit", { max: TITLE_MAX }) : undefined;
  const urlProblem = (editing && !trimmedUrl) || /^https:\/\/\S+$/.test(trimmedUrl) ? undefined : t("destinations.httpsRequired");
  const eventsProblem = events.length + records.length === 0 ? t("destinations.eventsRequired") : undefined;
  const sameEvents = editing !== null && editing.events.length === events.length && editing.events.every((event) => events.includes(event));
  const isDirty = recordsChanged || (editing
    ? trimmedName !== editing.name || trimmedUrl !== "" || !sameEvents
    : trimmedName !== "" || trimmedUrl !== "");
  const text = kindText[kind];

  const submit = () => {
    setSubmitted(true);
    if (busy || nameProblem || urlProblem || eventsProblem) return;
    const ordered = destinationEvents.filter((event) => events.includes(event));
    if (editing) {
      onSave(editing, {
        ...(trimmedName !== editing.name ? { name: trimmedName } : {}),
        ...(trimmedUrl ? { url: trimmedUrl } : {}),
        ...(recordsChanged ? { recordEvents: records } : {}),
        ...(!sameEvents ? { events: ordered } : {}),
      });
    } else {
      onAdd({ kind, name: trimmedName, url: trimmedUrl, events: ordered, recordEvents: records });
    }
  };

  return (
    <FormDrawer
      title={editing ? t("destinations.editTitle", { name: editing.name }) : t("destinations.add")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={editing ? t("destinations.save") : t("destinations.add")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      <FormSection>
        {!editing && (
          <RadioList label={t("destinations.sendTo")} value={kind} isDisabled={busy} onChange={(next) => setKind(next as DestinationKind)}>
            {destinationKinds.map((option) => (
              <RadioListItem key={option} value={option} label={kindText[option].label} description={kindText[option].hint} />
            ))}
          </RadioList>
        )}
        <TextInput
          label={t("destinations.name")}
          value={name}
          isDisabled={busy}
          hasAutoFocus
          labelTooltip={t("destinations.nameHelp")}
          status={submitted && nameProblem ? { type: "error", message: nameProblem } : undefined}
          onChange={setName}
        />
        <SecretField
          label={text.address}
          type="text"
          value={url}
          isDisabled={busy}
          isSaved={editing !== null}
          savedAs={editing?.targetHint.replace("…", "••••••")}
          placeholder={text.placeholder}
          hint={t("destinations.urlHelp")}
          status={submitted && urlProblem ? { type: "error", message: urlProblem } : undefined}
          onChange={setUrl}
        />
      </FormSection>
      {kind === "webhook" && (
        <FormSection>
          <CheckboxList
            label={t("destinations.recordEvents")}
            description={t("destinations.recordHint")}
            value={records}
            isDisabled={busy}
            onChange={(next) => setSelected(recordEvents.filter((event) => next.includes(event)))}
          >
            {recordEvents.map((event) => (
              <CheckboxListItem key={event} value={event} label={recordLabels[event]} />
            ))}
          </CheckboxList>
        </FormSection>
      )}
      <FormSection>
        <CheckboxList
          label={t("destinations.events")}
          description={t("destinations.eventsHelp")}
          value={events}
          isDisabled={busy}
          status={submitted && eventsProblem ? { type: "error", message: eventsProblem } : undefined}
          onChange={(next) => setEvents(destinationEvents.filter((event) => next.includes(event)))}
        >
          {destinationEvents.map((event) => (
            // A node wraps; a plain string would be cut to one line.
            <CheckboxListItem key={event} value={event} label={eventText[event].label} description={<>{eventText[event].description}</>} />
          ))}
        </CheckboxList>
      </FormSection>
    </FormDrawer>
  );
}

/** DESIGN.md pattern 12: a signed webhook's signing secret, shown once after it is added or rotated. */
function SigningSecretDialog({ destination, secret, rotated, onClose }: {
  destination: Destination;
  secret: string;
  rotated: boolean;
  onClose: () => void;
}) {
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  useEffect(() => { copyButton.current?.focus(); }, []);
  return (
    <InfoDialog
      title={rotated ? t("destinations.newSecret") : t("destinations.secret")}
      subtitle={<bdi>{destination.name}</bdi>}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label={t("home.done")} variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
      confirmation={<CheckboxInput label={t("destinations.stored")} value={stored} onChange={setStored} />}
    >
      <Banner
        status="warning"
        title={t("destinations.oneTime")}
        description={rotated
          ? t("destinations.rotatedHelp")
          : t("destinations.secretHelp")}
      />
      <SecretCard>
        <OneTimeValueField
          value={secret}
          label={t("destinations.secret")}
          copyLabel={t("destinations.copy")}
          copiedAnnouncement={t("destinations.copied")}
          copyFailedMessage={t("destinations.copyFailed")}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        <Trans ns="shell-home" t={t} i18nKey="destinations.signature"
          values={{ headerName: "X-Open-Compliance-Signature" }}
          components={{ signatureHeader: <MachineText>{null}</MachineText> }}
        />
      </Text>
    </InfoDialog>
  );
}

type Task =
  | { kind: "form"; target: FormTarget; error: string }
  | { kind: "remove"; destination: Destination; error: string }
  | { kind: "rotate"; destination: Destination; error: string }
  | { kind: "secret"; destination: Destination; secret: string; rotated: boolean };

/**
 * The workspace's own notification destinations (Settings, Notifications): Slack, Microsoft Teams and signed webhooks
 * an administrator adds here, each with the events it gets. A row's menu edits it, sends it a test message, pauses it,
 * rotates a webhook's signing secret and removes it. Addresses and secrets are sealed on the server and never read
 * back; without an encryption secret the server cannot keep them, so the section says what is missing instead.
 */
export function Destinations({ access, destinations, encryptionConfigured, onChanged }: {
  access: WorkspaceAccess;
  destinations: readonly Destination[];
  encryptionConfigured: boolean;
  /** Reads the page again: a change here also shows in the delivery log. */
  onChanged: () => void;
}) {
  const { t } = useTranslation("shell-home");
  const search = useListSearch(t("destinations.searchDestinations"), "destination");
  const visible = destinations.filter((destination) => search.matches(destination.name, kindText[destination.kind].label));
  const toast = useActionToast();
  const [task, setTask] = useState<Task>();
  const fail = (error: unknown, message: string) => {
    if (isAuthError(error)) return;
    setTask((current) => (current && current.kind !== "secret" ? { ...current, error: message } : current));
  };

  const add = useMutation({
    mutationFn: (input: Parameters<typeof createDestination>[1]) => createDestination(access, input),
    onSuccess: ({ destination, signingSecret }) => {
      onChanged();
      if (signingSecret) setTask({ kind: "secret", destination, secret: signingSecret, rotated: false });
      else {
        setTask(undefined);
        toast.done(t("destinations.added", { name: destination.name }));
      }
    },
    onError: (error) => fail(error, saveFailure(error)),
  });
  const save = useMutation({
    mutationFn: ({ destination, change }: { destination: Destination; change: Parameters<typeof updateDestination>[2] }) => (
      updateDestination(access, destination.id, change)
    ),
    onSuccess: (destination) => {
      onChanged();
      setTask(undefined);
      toast.done(t("destinations.saved", { name: destination.name }));
    },
    onError: (error) => fail(error, saveFailure(error)),
  });
  const pause = useMutation({
    mutationFn: (destination: Destination) => updateDestination(access, destination.id, { enabled: !destination.enabled }),
    onSuccess: (destination) => {
      onChanged();
      toast.done(destination.enabled ? t("destinations.resumed", { name: destination.name }) : t("destinations.pausedToast", { name: destination.name }));
    },
    onError: (error) => { if (!isAuthError(error)) toast.failed(t("destinations.changeFailed")); },
  });
  const test = useMutation({
    mutationFn: (destination: Destination) => testDestination(access, destination.id),
    onSuccess: (_delivery, destination) => {
      onChanged();
      toast.done(t("destinations.queued", { name: destination.name }));
    },
    onError: (error) => { if (!isAuthError(error)) toast.failed(t("notifications.testQueueFailure")); },
  });
  const rotate = useMutation({
    mutationFn: (destination: Destination) => rotateDestinationSecret(access, destination.id),
    onSuccess: ({ destination, signingSecret }) => {
      onChanged();
      setTask({ kind: "secret", destination, secret: signingSecret, rotated: true });
    },
    onError: (error) => fail(error, t("destinations.rotateFailed")),
  });
  const remove = useMutation({
    mutationFn: (destination: Destination) => removeDestination(access, destination.id),
    onSuccess: (_result, destination) => {
      onChanged();
      setTask(undefined);
      toast.done(t("destinations.removed", { name: destination.name }));
    },
    onError: (error) => fail(error, t("destinations.removeFailed")),
  });

  const menu = (destination: Destination) => (
    <RowHoverActions isBusy={pause.isPending || test.isPending}>
      <MoreMenu
        alignment="end"
        label={t("destinations.actionsFor", { name: destination.name })}
        items={[
          { label: t("destinations.edit"), onClick: () => setTask({ kind: "form", target: { kind: "edit", destination }, error: "" }) },
          { label: t("destinations.sendTest"), isDisabled: !destination.enabled || test.isPending, onClick: () => test.mutate(destination) },
          { label: destination.enabled ? t("destinations.pause") : t("destinations.resume"), isDisabled: pause.isPending, onClick: () => pause.mutate(destination) },
          ...(destination.kind === "webhook"
            ? [{ label: t("destinations.rotate"), onClick: () => setTask({ kind: "rotate", destination, error: "" }) }]
            : []),
          { label: t("destinations.remove"), variant: "destructive" as const, onClick: () => setTask({ kind: "remove", destination, error: "" }) },
        ]}
      />
    </RowHoverActions>
  );
  const identity = (destination: Destination, stacked: boolean) => (
    <ItemLines>
      <WrittenText><bdi>{destination.name}</bdi></WrittenText>
      <InlineFacts
        items={[
          kindText[destination.kind].label,
          <MachineText key="hint" type="supporting" color="secondary">{destination.targetHint}</MachineText>,
          eventsSummary(destination),
        ]}
      />
      {stacked && <DestinationStatus destination={destination} />}
    </ItemLines>
  );
  const columns: TableColumn<Destination>[] = [
    { key: "destination", header: t("destinations.destination"), width: proportional(2, { minWidth: 0 }), renderCell: (destination) => identity(destination, false) },
    { key: "health", header: t("notifications.status"), width: proportional(1.3, { minWidth: 0 }), renderCell: (destination) => <DestinationStatus destination={destination} /> },
    { key: "actions", header: <VisuallyHidden>{t("notifications.actions")}</VisuallyHidden>, width: pixel(56), align: "end", renderCell: menu },
  ];
  const narrowColumns: TableColumn<Destination>[] = [{
    key: "destination",
    header: t("destinations.destination"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (destination) => (
      <InlineRow vAlign="start" wrap="nowrap" fill="start" justify="between">
        {identity(destination, true)}
        {menu(destination)}
      </InlineRow>
    ),
  }];

  const formTask = task?.kind === "form" ? task : undefined;
  const removeTask = task?.kind === "remove" ? task : undefined;
  const rotateTask = task?.kind === "rotate" ? task : undefined;
  const secretTask = task?.kind === "secret" ? task : undefined;

  return (
    <Region
      title={t("destinations.title")}
      headingId="notifications-destinations"
      actions={encryptionConfigured ? (
        <Button
          label={t("destinations.add")}
          variant="secondary"
          onClick={() => { toast.clearFailures(); setTask({ kind: "form", target: { kind: "add" }, error: "" }); }}
        />
      ) : undefined}
    >
      {(destinations.length > 0 || search.q) && <FilterBar committedSearch={search.q}>{search.input}</FilterBar>}
      {destinations.length > 0 && !visible.length ? (
        <EmptyState variant="no-results" />
      ) : destinations.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label={t("destinations.landmark")}
          data={visible}
          idKey="id"
          verticalAlign="middle"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      ) : encryptionConfigured ? (
        <EmptyState variant="first-use" placement="region" hint={t("destinations.hint")}>
          {t("destinations.empty")}
        </EmptyState>
      ) : null}
      {!encryptionConfigured && (
        <NotSetUp
          capability={t("destinations.title")}
          consequence={t("destinations.requiresEncryption")}
          access={access}
          setupGuide={serverCapabilityGuideHref.notifications}
          guideAdvice={t("destinations.adminGuide")}
        />
      )}
      <OverlayPresence value={formTask}>
        {(active) => (
          <DestinationDrawer
            target={active.target}
            busy={add.isPending || save.isPending}
            error={active.error}
            onClose={() => setTask(undefined)}
            onAdd={(input) => add.mutate(input)}
            onSave={(destination, change) => save.mutate({ destination, change })}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={removeTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={t("destinations.removeTitle", { name: active.destination.name })}
            description={t("destinations.removeHelp")}
            error={active.error || undefined}
            actionLabel={active.error ? t("shell.retry") : t("destinations.removeDestination")}
            isBusy={remove.isPending}
            onConfirm={() => remove.mutate(active.destination)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={rotateTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={t("destinations.rotateTitle", { name: active.destination.name })}
            description={t("destinations.rotateHelp")}
            error={active.error || undefined}
            actionLabel={active.error ? t("shell.retry") : t("destinations.rotateSecret")}
            isBusy={rotate.isPending}
            onConfirm={() => rotate.mutate(active.destination)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={secretTask}>
        {(active) => (
          <SigningSecretDialog
            destination={active.destination}
            secret={active.secret}
            rotated={active.rotated}
            onClose={() => setTask(undefined)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
