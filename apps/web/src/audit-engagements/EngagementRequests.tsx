import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listDocuments } from "../evidence-documents/transport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ListRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person, PersonNameText } from "../ui/Person";
import { personName } from "../ui/personName";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { useIsNarrow } from "../ui/breakpoints";
import { AuditRequestStateText } from "../ui/status/AuditRequestStateText";
import { DueText, type TimeState } from "../ui/status/DueText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { auditEngagementKeys } from "./queries";
import {
  answerAttachmentHref,
  assignRequest,
  createRequest,
  decideAnswer,
  discardAnswer,
  importRequests,
  listRequests,
  postRequestMessage,
  prepareAnswer,
  previewImport,
  readRequest,
  sendAnswer,
  withdrawRequest,
  type AuditRequest,
  type AuditRequestAnswer,
  type AuditRequestDetail,
  type AuditRequestThread,
  type ImportPreview,
} from "./requestsTransport";
import { StarterRequestListDrawer } from "./StarterRequestListDrawer";
import { EngagementApiError, type AuditEngagement } from "./types";

type Filter = "open" | "answered" | "closed" | "all";

const WAITING_ON_ORGANIZATION = new Set<AuditRequest["state"]>(["open", "in_review", "returned"]);

function filterOf(request: AuditRequest): Exclude<Filter, "all"> {
  if (WAITING_ON_ORGANIZATION.has(request.state)) return "open";
  return request.state === "submitted" ? "answered" : "closed";
}

/** Accepted and withdrawn requests are settled: no owner to chase and nothing more to post. */
function isActive(request: AuditRequest) {
  return request.state !== "accepted" && request.state !== "withdrawn";
}

/**
 * The auditor's date. It always reads "Needed by"; only a missed date becomes a badge, and today
 * reads "Due today".
 */
function NeededBy({ date, state, size, hasLabel = true }: {
  date: string;
  state: TimeState;
  size?: StatusTextSize;
  /** False where a "Needed by" label already names the value. */
  hasLabel?: boolean;
}) {
  return (
    <DueText date={date} state={state === "due_soon" ? "none" : state}
      prefix={hasLabel ? "Needed by" : undefined} size={size} />
  );
}

function requestLabel(request: AuditRequest) {
  return `R-${request.number}`;
}

function plural(count: number, one: string, many = `${one}s`) {
  return `${count.toLocaleString("en")} ${count === 1 ? one : many}`;
}

function failureText(failure: unknown, fallback: string) {
  const code = failure instanceof EngagementApiError ? failure.code : undefined;
  switch (code) {
    case "audit_request_closed":
      return "This request is closed or waits on the audit team. Reload to see where it stands.";
    case "audit_request_limit_reached":
      return "This engagement holds the most requests it can.";
    case "answer_sender_is_preparer":
      return "Another operator sends the answer you prepared. If you are the only operator, say so and send it yourself.";
    case "engagement_completed":
    case "engagement_revoked":
      return "Requests cannot change after the engagement is completed or revoked.";
    default:
      return fallback;
  }
}

/** Runs one write at a time with its own abort, reporting auth failures to the screen. */
function useWrite(onAuthFailure: (error?: ApiError) => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  async function run<T>(write: (signal: AbortSignal) => Promise<T>, fallback: string): Promise<T | undefined> {
    if (busy) return undefined;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    try {
      const result = await write(withRequestTimeout(current.signal));
      return current.signal.aborted ? undefined : result;
    } catch (failure: unknown) {
      if (current.signal.aborted) return undefined;
      if (isAuthError(failure)) onAuthFailure(failure);
      else setError(failureText(failure, fallback));
      return undefined;
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }
  return { busy, error, setError, run };
}

/** Record a request: the audit team asks, or an operator records one the auditor sent another way. */
function NewRequestDrawer({ access, engagement, controls, isOpen, onClose, onCreated, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  controls: readonly { controlId: string; title: string }[];
  isOpen: boolean;
  onClose: () => void;
  onCreated: (detail: AuditRequestDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [title, setTitle] = useState("");
  const [detail, setDetail] = useState("");
  const [dueOn, setDueOn] = useState("");
  const [controlId, setControlId] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const write = useWrite(onAuthFailure);
  const missing = title.trim() ? undefined : "Say what is needed.";

  async function submit() {
    setSubmitted(true);
    if (missing) return;
    const created = await write.run(
      (signal) => createRequest(access, engagement.id, {
        title: title.trim(),
        ...(detail.trim() ? { detail: detail.trim() } : {}),
        ...(dueOn ? { auditorDueOn: dueOn } : {}),
        ...(controlId ? { controlId } : {}),
      }, signal),
      "The request could not be recorded. Try again.",
    );
    if (created) onCreated(created);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={access.role === "reviewer" ? "Ask for something" : "Record a request"}
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Record request"
      isSubmitting={write.busy}
      isDirty={title !== "" || detail !== "" || dueOn !== "" || controlId !== null}
      disabledReason={submitted ? missing : undefined}
      error={write.error || undefined}
    >
      {access.role === "operator" && (
        <Text as="p" color="secondary">
          Record a request the audit team sent another way, such as by email, so it is tracked with the rest.
        </Text>
      )}
      <TextInput label="What is needed" value={title} isRequired isDisabled={write.busy}
        status={submitted && missing ? { type: "error", message: missing } : undefined}
        onChange={setTitle} />
      <TextArea label="Details" value={detail} isOptional isDisabled={write.busy} onChange={setDetail} />
      <DateField label="Needed by" value={toDateValue(dueOn)} isOptional isDisabled={write.busy}
        onChange={(value) => setDueOn(value ?? "")} />
      {controls.length > 0 && (
        <Selector
          label="Control"
          description="Optional. The control of this engagement the request is about."
          placeholder="No control"
          options={controls.map((control) => ({ value: control.controlId, label: control.title }))}
          value={controlId}
          onChange={(value) => setControlId(value ?? null)}
          hasClear
          isOptional
          isDisabled={write.busy}
        />
      )}
    </FormDrawer>
  );
}

/** Import a request list from a spreadsheet saved as CSV, with a preview before anything is recorded. */
function ImportDrawer({ access, engagement, isOpen, onClose, onImported, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  isOpen: boolean;
  onClose: () => void;
  onImported: (result: { created: number; skipped: number }) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const write = useWrite(onAuthFailure);
  const missing = !preview ? "Choose the CSV file of the request list."
    : preview.problems.length > 0 ? "Fix the problems in the file first."
      : preview.rows.length === 0 ? "The file has no requests." : undefined;

  async function choose(value: File | File[] | null) {
    const chosen = Array.isArray(value) ? value[0] ?? null : value;
    setFile(chosen);
    write.setError("");
    setPreview(chosen ? previewImport(await chosen.text()) : null);
  }

  async function submit() {
    if (missing || !preview) return;
    const result = await write.run(
      (signal) => importRequests(access, engagement.id, preview.rows, signal),
      "The list could not be imported. Try again.",
    );
    if (result) onImported(result);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Import request list"
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={preview && preview.rows.length > 0 ? `Import ${plural(preview.rows.length, "request")}` : "Import"}
      isSubmitting={write.busy}
      isDirty={file !== null}
      disabledReason={missing}
      error={write.error || undefined}
    >
      <FormSection title="File">
        <Text as="p" color="secondary">
          Save the auditor's list as CSV with a header row. Columns: key and title, and optionally detail and due
          (YYYY-MM-DD). A row whose key this engagement already has is skipped, so importing an updated list adds only the
          new requests.
        </Text>
        <FileInput label="CSV file" value={file} accept=".csv,text/csv" isDisabled={write.busy}
          onChange={(value) => void choose(value)} />
      </FormSection>
      {preview && preview.problems.length > 0 && (
        <FormSection title="Problems">
          <DividerRows kind="log" aria-label="Problems in the file">
            {preview.problems.slice(0, 20).map((problem) => <Text key={problem}>{problem}</Text>)}
          </DividerRows>
        </FormSection>
      )}
      {preview && preview.problems.length === 0 && preview.rows.length > 0 && (
        <FormSection title={`${plural(preview.rows.length, "request")} to import`}>
          <Rows kind="log" aria-label="Requests to import" listStyle="none">
            {preview.rows.slice(0, 8).map((row) => (
              <ListRow key={row.key} title={<><Text color="secondary">{row.key}</Text> <bdi>{row.title}</bdi></>}
                meta={row.auditorDueOn ? <>Needed by <DateText value={row.auditorDueOn} /></> : undefined} />
            ))}
          </Rows>
          {preview.rows.length > 8 && <Text color="secondary">And {plural(preview.rows.length - 8, "more")}.</Text>}
        </FormSection>
      )}
    </FormDrawer>
  );
}

/** Assign an owner and an internal due date: the audit team sees neither. */
function AssignDrawer({ access, engagementId, request, isOpen, onClose, onSaved, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  request: AuditRequest;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: AuditRequestDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [owner, setOwner] = useState(request.owner?.id ?? "");
  const [dueOn, setDueOn] = useState(request.internalDueOn ?? "");
  const write = useWrite(onAuthFailure);

  async function submit() {
    const saved = await write.run(
      (signal) => assignRequest(access, engagementId, request.id, {
        ownerMemberId: owner || null,
        internalDueOn: dueOn || null,
      }, signal),
      "The owner could not be saved. Try again.",
    );
    if (saved) onSaved(saved);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Assign request"
      subtitle={`${requestLabel(request)} ${request.title}`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save"
      isSubmitting={write.busy}
      isDirty={owner !== (request.owner?.id ?? "") || dueOn !== (request.internalDueOn ?? "")}
      error={write.error || undefined}
    >
      <Text as="p" color="secondary">The owner prepares the answer. The audit team sees neither the owner nor this date.</Text>
      <PersonPicker access={access} role="operator" label="Owner" value={owner} isOptional
        knownPeople={request.owner ? [request.owner] : undefined}
        onChange={setOwner} onAuthFailure={onAuthFailure} isDisabled={write.busy} />
      <DateField label="Internal due date" value={toDateValue(dueOn)} isOptional isDisabled={write.busy}
        onChange={(value) => setDueOn(value ?? "")} />
    </FormDrawer>
  );
}

/** Prepare an answer: a note, and a link or an evidence document the audit team can open once it is sent. */
function AnswerDrawer({ access, engagementId, request, isOpen, onClose, onSaved, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  request: AuditRequest;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: AuditRequestDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [note, setNote] = useState("");
  const [reference, setReference] = useState("");
  const [attachment, setAttachment] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const write = useWrite(onAuthFailure);
  const documents = useQuery({
    queryKey: ["evidence-documents", access.workspaceId, access.memberId, "request-answer-choices"],
    queryFn: ({ signal }) => listDocuments({ search: "", classification: null }, null, withRequestTimeout(signal)),
  });
  const options = useMemo(() => (documents.data?.documents ?? [])
    .filter((doc) => !doc.currentVersion.tombstonedAt)
    .map((doc) => ({
      value: `${doc.id}:${doc.currentVersion.version}`,
      label: `${doc.title} (v${doc.currentVersion.version} · ${doc.currentVersion.fileName})`,
    })), [documents.data]);
  const missing = note.trim() ? undefined : "Write what the answer is.";

  async function submit() {
    setSubmitted(true);
    if (missing) return;
    const [documentId, version] = attachment ? attachment.split(":") : [];
    const saved = await write.run(
      (signal) => prepareAnswer(access, engagementId, request.id, {
        note: note.trim(),
        ...(reference.trim() ? { sourceReference: reference.trim() } : {}),
        ...(documentId ? { attachment: { documentId, version: Number(version) } } : {}),
      }, signal),
      "The answer could not be saved. Try again.",
    );
    if (saved) onSaved(saved);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Prepare answer"
      subtitle={`${requestLabel(request)} ${request.title}`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save answer"
      isSubmitting={write.busy}
      isDirty={note !== "" || reference !== "" || attachment !== null}
      disabledReason={submitted ? missing : undefined}
      error={write.error || undefined}
    >
      <Text as="p" color="secondary">
        The audit team sees the answer only after another operator sends it. If you are the only operator, you can send it
        yourself and the answer says so.
      </Text>
      <TextArea label="Answer" value={note} isRequired isDisabled={write.busy}
        status={submitted && missing ? { type: "error", message: missing } : undefined} onChange={setNote} />
      <TextInput label="Link or reference" value={reference} isOptional isDisabled={write.busy}
        description="Where the audit team finds it, such as an HTTPS link or a ticket number."
        onChange={setReference} />
      <Selector label="Evidence document" placeholder="No document" options={options} value={attachment}
        onChange={(value) => setAttachment(value ?? null)} hasClear isOptional isDisabled={write.busy || documents.isPending}
        description={documents.isError ? "Evidence documents could not be loaded." : undefined} />
    </FormDrawer>
  );
}

/** Return an answer to the organization with a reason. */
function ReturnDrawer({ access, engagementId, request, answer, isOpen, onClose, onSaved, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  request: AuditRequest;
  answer: AuditRequestAnswer;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: AuditRequestDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const write = useWrite(onAuthFailure);
  const missing = reason.trim() ? undefined : "Say what is missing.";

  async function submit() {
    setSubmitted(true);
    if (missing) return;
    const saved = await write.run(
      (signal) => decideAnswer(access, engagementId, request.id, answer.id, { decision: "returned", reason: reason.trim() }, signal),
      "The answer could not be returned. Try again.",
    );
    if (saved) onSaved(saved);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Return answer"
      subtitle={`${requestLabel(request)} ${request.title}`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Return answer"
      isSubmitting={write.busy}
      isDirty={reason !== ""}
      disabledReason={submitted ? missing : undefined}
      error={write.error || undefined}
    >
      <TextArea label="What is missing" value={reason} isRequired isDisabled={write.busy}
        status={submitted && missing ? { type: "error", message: missing } : undefined} onChange={setReason} />
    </FormDrawer>
  );
}

function AnswerBlock({ engagementId, request, answer }: { engagementId: string; request: AuditRequest; answer: AuditRequestAnswer }) {
  return (
    <TightStack>
      <WrittenText>{answer.note}</WrittenText>
      {answer.sourceReference && (
        /^https:\/\//.test(answer.sourceReference)
          ? <Link href={answer.sourceReference} target="_blank" rel="noopener noreferrer">{answer.sourceReference}</Link>
          : <Text color="secondary">{answer.sourceReference}</Text>
      )}
      {answer.attachment && (
        <Link href={answerAttachmentHref(engagementId, request.id, answer.id)} download>
          {answer.attachment.title} (v{answer.attachment.version})
        </Link>
      )}
      <Text type="supporting" color="secondary">
        <InlineFacts items={[
          <>Prepared by <PersonNameText name={personName(answer.preparedBy)} /></>,
          answer.sentAt
            ? (answer.singleOperator || !answer.sentBy
              ? <>Sent <DateText value={answer.sentAt} withTime /> by the only operator</>
              : <>Sent by <PersonNameText name={personName(answer.sentBy)} /> <DateText value={answer.sentAt} withTime /></>)
            : answer.discardedAt ? "Discarded" : "Not sent yet",
        ]} />
      </Text>
      {answer.decision === "accepted" || answer.decision === "returned"
        ? <AuditRequestStateText state={answer.decision} /> : null}
      {answer.decision === "returned" && answer.decisionReason && (
        <Text color="secondary">Returned: {answer.decisionReason}</Text>
      )}
    </TightStack>
  );
}

function Thread({ title, thread, detail, canPost, onPost, busy }: {
  title: string;
  thread: AuditRequestThread;
  detail: AuditRequestDetail;
  canPost: boolean;
  onPost: (thread: AuditRequestThread, body: string) => Promise<boolean>;
  busy: boolean;
}) {
  const [body, setBody] = useState("");
  const messages = detail.messages.filter((message) => message.thread === thread);
  return (
    <PeekBlock title={title}>
      <ContentStack>
        {messages.length === 0 ? (
          <Text color="secondary">No messages yet.</Text>
        ) : (
          <DividerRows kind="log" aria-label={title}>
            {messages.map((message) => (
              <TightStack key={message.id}>
                <InlineFacts items={[<Person person={message.author} inline />, <DateText value={message.postedAt} withTime />]} />
                <WrittenText>{message.body}</WrittenText>
              </TightStack>
            ))}
          </DividerRows>
        )}
        {canPost && (
          <TightStack>
            <TextArea label={thread === "internal" ? "Internal note" : "Message to the audit team"} value={body}
              isDisabled={busy} onChange={setBody} />
            <InlineRow>
              <Button label="Post" variant="secondary" isDisabled={busy || !body.trim()}
                onClick={() => void onPost(thread, body.trim()).then((posted) => { if (posted) setBody(""); })} />
            </InlineRow>
          </TightStack>
        )}
      </ContentStack>
    </PeekBlock>
  );
}

/** One request: what is asked, where it stands, its answers and its threads. */
function RequestPanel({ access, engagement, request, locked, onClose, onChanged, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  request: AuditRequest;
  locked: boolean;
  onClose: () => void;
  onChanged: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const key = auditEngagementKeys.request(access, engagement.id, request.id);
  const detail = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readRequest(engagement.id, request.id, withRequestTimeout(signal)),
  });
  const [drawer, setDrawer] = useState<"assign" | "answer" | "return" | null>(null);
  const [onlyOperator, setOnlyOperator] = useState(false);
  const write = useWrite(onAuthFailure);
  const operator = access.role === "operator";
  const shown = detail.data;
  const current = shown?.request ?? request;
  const pending = shown?.answers.find((answer) => answer.sentAt === null && answer.discardedAt === null);
  const lastSent = shown ? [...shown.answers].reverse().find((answer) => answer.sentAt !== null) : undefined;
  const visibleAnswers = shown?.answers.filter((answer) => operator || answer.sentAt !== null) ?? [];

  function saved(next: AuditRequestDetail, message: string) {
    queryClient.setQueryData(key, next);
    setDrawer(null);
    toast.done(message);
    onChanged();
  }

  async function act(write_: (signal: AbortSignal) => Promise<AuditRequestDetail>, message: string, fallback: string) {
    const next = await write.run(write_, fallback);
    if (next) saved(next, message);
  }

  async function post(thread: AuditRequestThread, body: string) {
    const next = await write.run(
      (signal) => postRequestMessage(access, engagement.id, request.id, { thread, body }, signal),
      "The message could not be posted. Try again.",
    );
    if (!next) return false;
    queryClient.setQueryData(key, next);
    onChanged();
    return true;
  }

  const waiting = WAITING_ON_ORGANIZATION.has(current.state);
  const canAnswer = operator && !locked && (current.state === "open" || current.state === "returned");
  const canDecide = !operator && !locked && current.state === "submitted" && lastSent !== undefined;
  // While an answer waits for its decision the audit team accepts or returns it; withdrawing sits
  // apart from those two choices.
  const canWithdraw = !operator && !locked && isActive(current) && current.state !== "submitted";
  const canSend = operator && !locked && pending !== undefined;
  const hasActions = (operator && !locked && waiting) || canAnswer || canSend || canWithdraw || canDecide;
  const ownPending = pending !== undefined && pending.preparedBy.id === access.memberId;

  return (
    <>
      <InfoDrawer
        title={`${requestLabel(current)} ${current.title}`}
        subtitle={engagement.title}
        isOpen
        onClose={onClose}
        isBusy={write.busy}
        footer={hasActions ? (
          <>
            {operator && !locked && waiting && <Button label="Assign" variant="secondary" onClick={() => setDrawer("assign")} />}
            {canAnswer && <Button label="Prepare answer" variant="primary" onClick={() => setDrawer("answer")} />}
            {operator && !locked && pending && (
              <>
                <Button label="Discard answer" variant="secondary" isDisabled={write.busy}
                  onClick={() => void act((signal) => discardAnswer(access, engagement.id, request.id, pending.id, signal),
                    "Answer discarded", "The answer could not be discarded. Try again.")} />
                <Button label="Send to audit team" variant="primary" isLoading={write.busy}
                  isDisabled={ownPending && !onlyOperator}
                  onClick={() => void act((signal) => sendAnswer(access, engagement.id, request.id, pending.id, ownPending && onlyOperator, signal),
                    "Answer sent to the audit team", "The answer could not be sent. Try again.")} />
              </>
            )}
            {canWithdraw && (
              <Button label="Withdraw" variant="secondary" isDisabled={write.busy}
                onClick={() => void act((signal) => withdrawRequest(access, engagement.id, request.id, signal),
                  "Request withdrawn", "The request could not be withdrawn. Try again.")} />
            )}
            {canDecide && lastSent && (
              <>
                <Button label="Return" variant="secondary" onClick={() => setDrawer("return")} />
                <Button label="Accept" variant="primary" isLoading={write.busy}
                  onClick={() => void act((signal) => decideAnswer(access, engagement.id, request.id, lastSent.id, { decision: "accepted" }, signal),
                    "Answer accepted", "The answer could not be accepted. Try again.")} />
              </>
            )}
          </>
        ) : undefined}
      >
        <PeekBlock>
          <Facts
            placement="peek"
            items={[
              { label: "State", value: <AuditRequestStateText state={current.state} /> },
              { label: "Needed by", value: current.auditorDueOn
                ? <NeededBy date={current.auditorDueOn} state={current.dueState} hasLabel={false} /> : undefined },
              ...(operator ? [
                { label: "Owner", value: current.owner
                  ? <Person person={current.owner} inline /> : isActive(current) ? "Nobody yet" : undefined },
                { label: "Internal due", value: current.internalDueOn
                  ? <DueText date={current.internalDueOn} state={current.internalDueState} /> : undefined },
              ] : []),
              { label: "Control", value: current.controlTitle ?? undefined },
              { label: "Sample", value: current.sampleLabel ?? undefined },
              { label: "Requested", value: <InlineFacts items={[<Person person={current.requestedBy} inline />, <DateText value={current.requestedAt} withTime />]} /> },
              ...(operator && current.importKey ? [{ label: "List key", value: current.importKey }] : []),
            ]}
          />
        </PeekBlock>
        {current.detail && (
          <PeekBlock title="Details">
            <WrittenText>{current.detail}</WrittenText>
          </PeekBlock>
        )}
        {write.error && <Banner status="error" title={write.error} />}
        {detail.isError && <PageFailure kind="load" title="The request could not be loaded" onRetry={() => void detail.refetch()} />}
        {!shown && !detail.isError && <RegionSkeleton label="Loading request" rows={3} />}
        {shown && (
          <>
            {visibleAnswers.length > 0 && (
              <PeekBlock title="Answers">
                <DividerRows kind="log" aria-label="Answers">
                  {visibleAnswers.map((answer) => (
                    <AnswerBlock key={answer.id} engagementId={engagement.id} request={current} answer={answer} />
                  ))}
                </DividerRows>
                {operator && !locked && ownPending && (
                  <CheckboxInput label="I am the only operator" value={onlyOperator} onChange={setOnlyOperator}
                    description="Send the answer you prepared yourself. The audit team sees that one person prepared and sent it." />
                )}
              </PeekBlock>
            )}
            <Thread title="With the audit team" thread="shared" detail={shown} canPost={!locked && isActive(current)}
              onPost={post} busy={write.busy} />
            {operator && (
              <Thread title="Internal" thread="internal" detail={shown} canPost={!locked && isActive(current)} onPost={post} busy={write.busy} />
            )}
          </>
        )}
      </InfoDrawer>
      {drawer === "assign" && (
        <AssignDrawer access={access} engagementId={engagement.id} request={current} isOpen onClose={() => setDrawer(null)}
          onAuthFailure={onAuthFailure} onSaved={(next) => saved(next, "Request assigned")} />
      )}
      {drawer === "answer" && (
        <AnswerDrawer access={access} engagementId={engagement.id} request={current} isOpen onClose={() => setDrawer(null)}
          onAuthFailure={onAuthFailure} onSaved={(next) => saved(next, "Answer saved")} />
      )}
      {drawer === "return" && lastSent && (
        <ReturnDrawer access={access} engagementId={engagement.id} request={current} answer={lastSent} isOpen
          onClose={() => setDrawer(null)} onAuthFailure={onAuthFailure} onSaved={(next) => saved(next, "Answer returned")} />
      )}
    </>
  );
}

/**
 * The engagement's request list: what the audit team asked for and where each request stands. The organization
 * assigns, talks internally and prepares answers; another operator sends them; the audit team accepts or returns.
 */
export default function EngagementRequests({ access, engagement, controls, locked, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  controls: readonly { controlId: string; title: string }[];
  locked: boolean;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const listKey = auditEngagementKeys.requests(access, engagement.id);
  const list = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) => listRequests(engagement.id, withRequestTimeout(signal)),
  });
  const [filter, setFilter] = useState<Filter>("open");
  const [drawer, setDrawer] = useState<"new" | "import" | "starter" | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const operator = access.role === "operator";
  const requests = list.data?.requests ?? [];
  const counts = { open: 0, answered: 0, closed: 0, all: requests.length };
  const narrow = useIsNarrow();
  for (const request of requests) counts[filterOf(request)] += 1;
  const filterOptions: { value: Filter; label: string }[] = [
    { value: "open", label: `${operator ? "Open" : "Waiting"} ${counts.open}` },
    { value: "answered", label: `${operator ? "With auditor" : "To review"} ${counts.answered}` },
    { value: "closed", label: `Closed ${counts.closed}` },
    { value: "all", label: `All ${counts.all}` },
  ];
  const chooseFilter = (value: string | null) =>
    setFilter(value === "answered" || value === "closed" || value === "all" ? value : "open");
  const overdue = requests.filter((request) => request.dueState === "overdue"
    || (operator && request.internalDueState === "overdue")).length;
  const shown = filter === "all" ? requests : requests.filter((request) => filterOf(request) === filter);
  const open = requests.find((request) => request.id === openId);
  const refresh = () => void queryClient.invalidateQueries({ queryKey: listKey });
  const existingKeys = useMemo(
    () => new Set(requests.flatMap((request) => (request.importKey ? [request.importKey] : []))),
    [requests],
  );

  return (
    <Region
      title="Requests"
      isTitleHidden
      headingId="engagement-requests-heading"
      level={2}
      description={operator
        ? "What the audit team asked for. Assign each request, prepare the answer, and have another operator send it."
        : "What you asked the organization for. Accept an answer or return it with what is missing."}
      actions={!locked ? (
        <InlineRow>
          {operator && <Button label="Add from starter list" variant="secondary" onClick={() => setDrawer("starter")} />}
          {operator && <Button label="Import list" variant="secondary" onClick={() => setDrawer("import")} />}
          <Button label={operator ? "Record request" : "Ask for something"} variant="secondary" onClick={() => setDrawer("new")} />
        </InlineRow>
      ) : undefined}
    >
      {list.isPending && <RegionSkeleton label="Loading requests" rows={3} />}
      {list.isError && <PageFailure kind="load" title="Requests could not be loaded" onRetry={() => void list.refetch()} />}
      {list.data && (requests.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No requests yet"
          description={operator
            ? "Start from a list of what auditors commonly ask for, import the auditor's own list, or record a request they sent another way."
            : "Ask the organization for what you need to see. They answer here, and you accept or return each answer."}
        />
      ) : (
        <ContentStack>
          <InlineRow vAlign={narrow ? "end" : "center"}>
            {/* Four counted choices do not fit side by side on a phone, so they become a dropdown there. */}
            {narrow ? (
              <Selector label="Show requests" options={filterOptions} value={filter} onChange={chooseFilter} />
            ) : (
              <SegmentedControl label="Show requests" value={filter} onChange={chooseFilter}>
                {filterOptions.map((option) => (
                  <SegmentedControlItem key={option.value} value={option.value} label={option.label} />
                ))}
              </SegmentedControl>
            )}
            {overdue > 0 && <Text color="secondary" hasTabularNumbers>{plural(overdue, "overdue request")}</Text>}
          </InlineRow>
          {shown.length === 0 ? (
            <Text color="secondary">No requests here.</Text>
          ) : (
            <Rows aria-label="Requests">
              {shown.map((request) => (
                <ListRow
                  key={request.id}
                  title={<><Text color="secondary" hasTabularNumbers>{requestLabel(request)}</Text> <bdi>{request.title}</bdi></>}
                  status={<AuditRequestStateText state={request.state} />}
                  meta={(
                    <InlineFacts items={[
                      request.auditorDueOn ? <NeededBy date={request.auditorDueOn} state={request.dueState} size="supporting" /> : undefined,
                      operator && isActive(request)
                        ? (request.owner ? <PersonNameText name={personName(request.owner)} /> : "No owner")
                        : undefined,
                      request.controlTitle ?? undefined,
                      request.sampleLabel ?? undefined,
                      request.messageCount > 0 ? plural(request.messageCount, "message") : undefined,
                    ]} />
                  )}
                  onActivate={() => setOpenId(request.id)}
                  activateLabel={`Open ${requestLabel(request)} ${request.title}`}
                  isCurrent={request.id === openId}
                />
              ))}
            </Rows>
          )}
        </ContentStack>
      ))}
      {open && (
        <RequestPanel access={access} engagement={engagement} request={open} locked={locked}
          onClose={() => setOpenId(null)} onChanged={refresh} onAuthFailure={onAuthFailure} />
      )}
      {drawer === "new" && (
        <NewRequestDrawer access={access} engagement={engagement} controls={controls} isOpen
          onClose={() => setDrawer(null)} onAuthFailure={onAuthFailure}
          onCreated={(detail) => {
            setDrawer(null);
            toast.done("Request recorded");
            refresh();
            setFilter("open");
            setOpenId(detail.request.id);
          }} />
      )}
      {drawer === "starter" && (
        <StarterRequestListDrawer access={access} engagement={engagement} isOpen existingKeys={existingKeys}
          onClose={() => setDrawer(null)} onAuthFailure={onAuthFailure}
          onAdded={(result) => {
            setDrawer(null);
            toast.done(`${plural(result.created, "request")} added`);
            refresh();
            setFilter("open");
          }} />
      )}
      {drawer === "import" && (
        <ImportDrawer access={access} engagement={engagement} isOpen onClose={() => setDrawer(null)} onAuthFailure={onAuthFailure}
          onImported={(result) => {
            setDrawer(null);
            toast.done(result.skipped > 0
              ? `${plural(result.created, "request")} imported, ${result.skipped} already listed`
              : `${plural(result.created, "request")} imported`);
            refresh();
          }} />
      )}
    </Region>
  );
}
