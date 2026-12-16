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
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  EmptyState,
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

const kindText: Record<DestinationKind, { label: string; address: string; hint: string; placeholder: string }> = {
  slack: {
    label: "Slack",
    address: "Incoming webhook URL",
    hint: "From an incoming webhook of a Slack app, which posts to one channel.",
    placeholder: "https://hooks.slack.com/services/…",
  },
  teams: {
    label: "Microsoft Teams",
    address: "Workflow URL",
    hint: "From a Teams workflow that posts to a channel when a webhook request is received. Office 365 connector URLs no longer work.",
    placeholder: "https://…",
  },
  webhook: {
    label: "Signed webhook",
    address: "Endpoint URL",
    hint: "An HTTPS endpoint of yours. Each request is signed with a secret you get once it is added.",
    placeholder: "https://…",
  },
};

/** What a destination can receive, in the workspace's words (a destination is a channel, not a member). */
const eventText: Record<DestinationEvent, { label: string; description: string }> = {
  failed_checks: { label: "Failed checks", description: "Checks that failed, one message for each collection run." },
  connector_health: { label: "Connector health", description: "A connector that needs attention or lost its access." },
  assignments: { label: "Assigned work", description: "Evidence requests, tasks and policies given to someone." },
  approvals: { label: "Approvals", description: "An approval that is asked for, and the decision." },
  due_reminders: { label: "Reminders", description: "Work that is due or overdue." },
  auditor_follow_ups: { label: "Auditor follow-ups", description: "Questions an auditor asks, the replies, and when one is resolved." },
  engagement_access: { label: "Audit access", description: "When someone is given access to an audit." },
  work_digest: { label: "Digest", description: "The digest of work due, at the workspace's digest hour." },
};

/** The events a new destination starts with: the two a shared channel is usually for. */
const DEFAULT_EVENTS: DestinationEvent[] = ["failed_checks", "connector_health"];

function eventsSummary(events: readonly DestinationEvent[]): string {
  if (events.length === 0) return "No events";
  if (events.length === destinationEvents.length) return "Every event";
  const labels = destinationEvents.filter((event) => events.includes(event)).map((event) => eventText[event].label);
  return labels.length <= 2 ? labels.join(", ") : `${labels.slice(0, 2).join(", ")} and ${labels.length - 2} more`;
}

function DestinationStatus({ destination }: { destination: Destination }) {
  const health = destination.health as DestinationHealth;
  const detail = destination.lastAttemptAt
    ? <>{destination.lastStatus === "sent" ? "Last sent" : "Last tried"} <DateText value={destination.lastAttemptAt} withTime /></>
    : health === "paused" ? undefined : "No messages yet";
  if (health === "paused") return <StatusMark form="plain" label="Paused" detail={detail} />;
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
      return "This is an Office 365 connector URL, which Microsoft retired. Create a Teams workflow and use its URL.";
    case "invalid_endpoint_url":
      return "Enter a public https:// address. Slack needs a hooks.slack.com address.";
    case "encryption_not_configured":
      return "The server has no encryption secret, so it cannot keep the address. Set one on the server first.";
    case "invalid_request":
      return "Enter a name on one line and choose at least one event.";
    default:
      return "The destination could not be saved. Try again.";
  }
}

type FormTarget = { kind: "add" } | { kind: "edit"; destination: Destination };

function DestinationDrawer({ target, busy, error, onClose, onAdd, onSave }: {
  target: FormTarget;
  busy: boolean;
  error: string;
  onClose: () => void;
  onAdd: (input: { kind: DestinationKind; name: string; url: string; events: DestinationEvent[] }) => void;
  onSave: (destination: Destination, change: { name?: string; url?: string; events?: DestinationEvent[] }) => void;
}) {
  const editing = target.kind === "edit" ? target.destination : null;
  const [kind, setKind] = useState<DestinationKind>(editing?.kind ?? "slack");
  const [name, setName] = useState(editing?.name ?? "");
  const [url, setUrl] = useState("");
  const [events, setEvents] = useState<DestinationEvent[]>(editing ? [...editing.events] : DEFAULT_EVENTS);
  const [submitted, setSubmitted] = useState(false);

  const trimmedName = name.trim();
  const trimmedUrl = url.trim();
  const nameProblem = !trimmedName || [...trimmedName].length > TITLE_MAX ? `Enter a name of up to ${TITLE_MAX} characters.` : undefined;
  const urlProblem = (editing && !trimmedUrl) || /^https:\/\/\S+$/.test(trimmedUrl) ? undefined : "Enter an address that starts with https://.";
  const eventsProblem = events.length === 0 ? "Choose at least one event." : undefined;
  const sameEvents = editing !== null && editing.events.length === events.length && editing.events.every((event) => events.includes(event));
  const isDirty = editing
    ? trimmedName !== editing.name || trimmedUrl !== "" || !sameEvents
    : trimmedName !== "" || trimmedUrl !== "";
  const text = kindText[kind];

  const submit = () => {
    setSubmitted(true);
    if (busy || nameProblem || urlProblem || eventsProblem) return;
    const ordered = destinationEvents.filter((event) => events.includes(event));
    if (editing) {
      onSave(editing, {
        ...(trimmedName !== editing.name ? { name: trimmedName } : {}),
        ...(trimmedUrl ? { url: trimmedUrl } : {}),
        ...(!sameEvents ? { events: ordered } : {}),
      });
    } else {
      onAdd({ kind, name: trimmedName, url: trimmedUrl, events: ordered });
    }
  };

  return (
    <FormDrawer
      title={editing ? `Edit ${editing.name}` : "Add destination"}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={editing ? "Save destination" : "Add destination"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      {!editing && (
        <RadioList label="Send to" value={kind} isDisabled={busy} onChange={(next) => setKind(next as DestinationKind)}>
          {destinationKinds.map((option) => (
            <RadioListItem key={option} value={option} label={kindText[option].label} description={kindText[option].hint} />
          ))}
        </RadioList>
      )}
      <TextInput
        label="Name"
        value={name}
        isDisabled={busy}
        hasAutoFocus
        description="How the delivery log names it, such as the channel it posts to."
        status={submitted && nameProblem ? { type: "error", message: nameProblem } : undefined}
        onChange={setName}
      />
      <TextInput
        label={text.address}
        value={url}
        isDisabled={busy}
        isOptional={editing !== null}
        placeholder={editing ? editing.targetHint : text.placeholder}
        description={editing
          ? "Saved and never shown again. Leave empty to keep it, or enter a new one to replace it."
          : "Kept encrypted on the server and never shown again."}
        status={submitted && urlProblem ? { type: "error", message: urlProblem } : undefined}
        onChange={setUrl}
      />
      <CheckboxList
        label="Events"
        description="What is posted there. Members keep their own choices for email and the inbox."
        value={events}
        isDisabled={busy}
        status={submitted && eventsProblem ? { type: "error", message: eventsProblem } : undefined}
        onChange={(next) => setEvents(destinationEvents.filter((event) => next.includes(event)))}
      >
        {destinationEvents.map((event) => (
          <CheckboxListItem key={event} value={event} label={eventText[event].label} description={eventText[event].description} />
        ))}
      </CheckboxList>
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
      title={rotated ? "New signing secret" : "Signing secret"}
      subtitle={<bdi>{destination.name}</bdi>}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label="Done" variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
    >
      <Banner
        status="warning"
        title="This signing secret is shown only once"
        description={rotated
          ? "Requests are signed with it from now on, so update your endpoint now. If it is lost, rotate it again."
          : "It cannot be shown again. If it is lost, rotate it for a new one."}
      />
      <SecretCard>
        <OneTimeValueField
          value={secret}
          label="Signing secret"
          copyLabel="Copy signing secret"
          copiedAnnouncement="Signing secret copied"
          copyFailedMessage="Could not copy the signing secret. Select it and copy it manually."
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        Your endpoint checks each request's <MachineText>X-Open-Compliance-Signature</MachineText> header: an HMAC-SHA256
        of the timestamp header, a dot and the request body, made with this secret.
      </Text>
      <CheckboxInput label="I stored this signing secret" value={stored} onChange={setStored} />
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
        toast.done(`${destination.name} added`);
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
      toast.done(`${destination.name} saved`);
    },
    onError: (error) => fail(error, saveFailure(error)),
  });
  const pause = useMutation({
    mutationFn: (destination: Destination) => updateDestination(access, destination.id, { enabled: !destination.enabled }),
    onSuccess: (destination) => {
      onChanged();
      toast.done(destination.enabled ? `${destination.name} resumed` : `${destination.name} paused`);
    },
    onError: (error) => { if (!isAuthError(error)) toast.failed("The destination could not be changed. Try again."); },
  });
  const test = useMutation({
    mutationFn: (destination: Destination) => testDestination(access, destination.id),
    onSuccess: (_delivery, destination) => {
      onChanged();
      toast.done(`Test message queued for ${destination.name}`);
    },
    onError: (error) => { if (!isAuthError(error)) toast.failed("The test message could not be queued. Try again."); },
  });
  const rotate = useMutation({
    mutationFn: (destination: Destination) => rotateDestinationSecret(access, destination.id),
    onSuccess: ({ destination, signingSecret }) => {
      onChanged();
      setTask({ kind: "secret", destination, secret: signingSecret, rotated: true });
    },
    onError: (error) => fail(error, "The signing secret could not be rotated. Try again."),
  });
  const remove = useMutation({
    mutationFn: (destination: Destination) => removeDestination(access, destination.id),
    onSuccess: (_result, destination) => {
      onChanged();
      setTask(undefined);
      toast.done(`${destination.name} removed`);
    },
    onError: (error) => fail(error, "The destination could not be removed. Try again."),
  });

  const menu = (destination: Destination) => (
    <RowHoverActions isBusy={pause.isPending || test.isPending}>
      <MoreMenu
        alignment="end"
        label={`Actions for ${destination.name}`}
        items={[
          { label: "Edit", onClick: () => setTask({ kind: "form", target: { kind: "edit", destination }, error: "" }) },
          { label: "Send test message", isDisabled: !destination.enabled || test.isPending, onClick: () => test.mutate(destination) },
          { label: destination.enabled ? "Pause" : "Resume", isDisabled: pause.isPending, onClick: () => pause.mutate(destination) },
          ...(destination.kind === "webhook"
            ? [{ label: "Rotate signing secret", onClick: () => setTask({ kind: "rotate", destination, error: "" }) }]
            : []),
          { label: "Remove", variant: "destructive" as const, onClick: () => setTask({ kind: "remove", destination, error: "" }) },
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
          eventsSummary(destination.events),
        ]}
      />
      {stacked && <DestinationStatus destination={destination} />}
    </ItemLines>
  );
  const columns: TableColumn<Destination>[] = [
    { key: "destination", header: "Destination", width: proportional(2, { minWidth: 0 }), renderCell: (destination) => identity(destination, false) },
    { key: "health", header: "Status", width: proportional(1.3, { minWidth: 0 }), renderCell: (destination) => <DestinationStatus destination={destination} /> },
    { key: "actions", header: <VisuallyHidden>Actions</VisuallyHidden>, width: pixel(56), align: "end", renderCell: menu },
  ];
  const narrowColumns: TableColumn<Destination>[] = [{
    key: "destination",
    header: "Destination",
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
      title="Destinations"
      headingId="notifications-destinations"
      actions={encryptionConfigured ? (
        <Button
          label="Add destination"
          variant="secondary"
          onClick={() => { toast.clearFailures(); setTask({ kind: "form", target: { kind: "add" }, error: "" }); }}
        />
      ) : undefined}
    >
      {destinations.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label="Notification destinations"
          data={[...destinations]}
          idKey="id"
          verticalAlign="middle"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      ) : encryptionConfigured ? (
        <EmptyState variant="first-use" placement="region" hint="Add a Slack or Microsoft Teams channel, or a signed webhook of your own.">
          No destinations yet
        </EmptyState>
      ) : null}
      {!encryptionConfigured && (
        <NotSetUp
          capability="Destinations"
          consequence="Slack, Microsoft Teams and webhook destinations cannot be added until the server has an encryption secret to keep their addresses."
          access={access}
          setupGuideHref={serverCapabilityGuideHref.notifications}
          guideAdvice="Your server administrator sets the encryption secret in the server's settings, as the guide lists."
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
            title={`Remove ${active.destination.name}?`}
            description="Nothing more is posted there and its saved address is deleted. Messages already in the delivery log stay."
            error={active.error || undefined}
            actionLabel={active.error ? "Retry" : "Remove destination"}
            isBusy={remove.isPending}
            onConfirm={() => remove.mutate(active.destination)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={rotateTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={`Rotate the signing secret of ${active.destination.name}?`}
            description="The current secret stops working at once: every request after this is signed with the new one, so your endpoint refuses them until it has it."
            error={active.error || undefined}
            actionLabel={active.error ? "Retry" : "Rotate secret"}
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
