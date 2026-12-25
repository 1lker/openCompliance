import { translate, inlineCount } from "../i18n/auditEngagements";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DocumentSearchField, useDocumentVersionPicker } from "../controls/DocumentVersionPicker";
import type { EvidenceDocument } from "../evidence-documents/transport";
import { reachesSection } from "../workspace-session/capabilities";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { todayUtcDate } from "../shared/utcDate";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ItemLines, ListRow, PageFailure, RegisterTable, Rows, RowSummary, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Person, PersonNameText } from "../ui/Person";
import { personName } from "../ui/personName";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { ReferenceText } from "../ui/ReferenceText";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { useIsNarrow } from "../ui/breakpoints";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AuditRequestStateText } from "../ui/status/AuditRequestStateText";
import { DueText, type TimeState } from "../ui/status/DueText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { engagementHref } from "./helpers";
import { auditEngagementKeys } from "./queries";
import {
  isActive, answerAttachmentHref,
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
  isWaitingOnOrganization,
} from "./requestsTransport";
import { StarterRequestListDrawer } from "./StarterRequestListDrawer";
import { EngagementApiError, type AuditEngagement } from "./types";
import { EmptyState as OcEmptyState } from "../ui/states";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";
import { TEXT_MAX } from "../shared/limits";
import { codePointLength } from "../shared/decoders";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** The longest title of a request, longer than other records' (`apps/api/crates/audit/src/audit_engagement/requests.rs` `TITLE_MAX`). */
const REQUEST_TITLE_MAX = 200;
/** The longest link or reference an answer takes (`apps/api/crates/audit/src/audit_engagement/requests.rs` `REFERENCE_MAX`). */
const REFERENCE_MAX = 512;

/** What to say under a field whose text is past its limit; nothing while it fits. */
function tooLongText(text: string, limit: number): string | undefined {
  return codePointLength(text.trim()) > limit ? translate("useUpToLimitCharacters", { limit: formatCount(limit) }) : undefined;
}

/** A field's error in the shape its `status` takes. */
function errorStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

type Filter = "open" | "answered" | "closed" | "all";

function filterOf(request: AuditRequest): Exclude<Filter, "all"> {
  if (isWaitingOnOrganization(request)) return "open";
  return request.state === "submitted" ? "answered" : "closed";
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
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <DueText date={date} state={state === "due_soon" ? "none" : state}
      prefix={hasLabel ? auditT("neededBy") : undefined} size={size} />
  );
}

function requestLabel(request: AuditRequest) {
  return `R-${request.number}`;
}

/**
 * The requests of one engagement with their due date, owner and state each in its own column, so a reader finds the
 * late one or the one nobody owns by going down a column. A column no shown request has a value for is left out.
 */
function RequestsTable({ requests, engagementId, operator, hidesPlainOpen, openId, onOpen }: {
  requests: AuditRequest[];
  engagementId: string;
  operator: boolean;
  /**
   * Under the Open filter a plain `Open` chip repeats the filter the operator sees (DESIGN.md 2.6 rule 1, product
   * owner's choice, 17 Dec 2026); every other state there, and every state under All, keeps its chip.
   */
  hidesPlainOpen: boolean;
  openId: string | null;
  onOpen: (id: string) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const title = (request: AuditRequest) => (
    <>
      <Link
        href={engagementHref({ engagementId, section: "requests", requestId: request.id })}
        color="inherit"
        aria-current={request.id === openId ? "true" : undefined}
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          // A click elsewhere on the row runs this link without focusing it, and closing the panel returns the focus here.
          event.currentTarget.focus();
          onOpen(request.id);
        }}
      >
        <bdi>{request.title}</bdi>
      </Link>
      {" "}<Text type="supporting" color="secondary" textWrap="nowrap" hasTabularNumbers>{requestLabel(request)}</Text>
    </>
  );
  const showsState = (request: AuditRequest) => !(hidesPlainOpen && request.state === "open");
  const state = (request: AuditRequest) => (showsState(request) ? <AuditRequestStateText state={request.state} /> : null);
  const showsOwner = (request: AuditRequest) => operator && isActive(request);
  const context = (request: AuditRequest) => [
    request.controlTitle ?? undefined,
    // A request made from a sample ends its title with the sample, so the row repeats it only after a new title.
    request.sampleLabel && !request.title.endsWith(request.sampleLabel) ? request.sampleLabel : undefined,
    request.messageCount > 0 ? translate("counts.message", { count: request.messageCount, value: formatCount(request.messageCount) }) : undefined,
  ];
  const columns: TableColumn<AuditRequest>[] = [{
    key: "request",
    header: auditT("requestColumn"),
    width: proportional(2.6, { minWidth: 0 }),
    renderCell: (request) => (
      <ItemLines lead={title(request)} supporting={context(request).some(Boolean) && <InlineFacts items={context(request)} />} />
    ),
  }];
  if (requests.some((request) => request.auditorDueOn)) {
    columns.push({
      key: "neededBy",
      header: auditT("neededBy"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (request) => request.auditorDueOn && <NeededBy date={request.auditorDueOn} state={request.dueState} hasLabel={false} />,
    });
  }
  if (requests.some(showsOwner)) {
    columns.push({
      key: "owner",
      header: auditT("owner"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (request) => showsOwner(request) && (request.owner
        ? <Person person={request.owner} />
        : <Text color="secondary">{auditT("noOwner")}</Text>),
    });
  }
  if (requests.some(showsState)) {
    columns.push({ key: "state", header: auditT("state"), width: proportional(1.3, { minWidth: 0 }), renderCell: state });
  }
  const narrowColumns: TableColumn<AuditRequest>[] = [{
    key: "request",
    header: auditT("requestColumn"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (request) => (
      <RowSummary
        title={title(request)}
        status={state(request)}
        meta={(
          <InlineFacts items={[
            request.auditorDueOn ? <NeededBy date={request.auditorDueOn} state={request.dueState} size="supporting" /> : undefined,
            showsOwner(request)
              ? (request.owner ? <Person person={request.owner} inline size="supporting" /> : auditT("noOwner"))
              : undefined,
            ...context(request),
          ]} />
        )}
      />
    ),
  }];
  return (
    <RegisterTable aria-label={auditT("requests")} data={requests} idKey="id" columns={columns} narrowColumns={narrowColumns} isOneColumnList />
  );
}

function failureText(failure: unknown, fallback: string) {
  const code = failure instanceof EngagementApiError ? failure.code : undefined;
  switch (code) {
    case "audit_request_closed":
      return translate("thisRequestIsClosedOrWaitsOnTheAudit");
    case "audit_request_limit_reached":
      return translate("thisEngagementHoldsTheMostRequestsItCan");
    case "answer_sender_is_preparer":
      return translate("answerNotSentAnotherPersonCan");
    case "engagement_completed":
    case "engagement_revoked":
      return translate("requestsCannotChangeAfterTheEngagementIsCompletedOr");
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
  const { t: auditT } = useTranslation("audit-engagements");
  const [title, setTitle] = useState("");
  const [detail, setDetail] = useState("");
  const [dueOn, setDueOn] = useState("");
  const [controlId, setControlId] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const write = useWrite(onAuthFailure);
  const missing = title.trim() ? undefined : auditT("sayWhatIsNeeded");
  const titleTooLong = tooLongText(title, REQUEST_TITLE_MAX);
  const detailTooLong = tooLongText(detail, TEXT_MAX);
  // The audit team asks for something still to come. An operator also records requests that arrived another way, whose
  // date may have passed.
  const earliest = access.role === "reviewer" ? todayUtcDate() : undefined;

  async function submit() {
    setSubmitted(true);
    if (missing || titleTooLong || detailTooLong) return;
    const created = await write.run(
      (signal) => createRequest(access, engagement.id, {
        title: title.trim(),
        ...(detail.trim() ? { detail: detail.trim() } : {}),
        ...(dueOn ? { auditorDueOn: dueOn } : {}),
        ...(controlId ? { controlId } : {}),
      }, signal),
      auditT("theRequestCouldNotBeRecordedTryAgain"),
    );
    if (created) onCreated(created);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={access.role === "reviewer" ? auditT("askForSomething") : auditT("recordARequest")}
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={access.role === "reviewer" ? auditT("sendRequest") : auditT("recordRequest")}
      isSubmitting={write.busy}
      isDirty={title !== "" || detail !== "" || dueOn !== "" || controlId !== null}
      error={write.error || undefined}
    >
      {access.role === "operator" && (
        <Text as="p" color="secondary">{auditT("recordARequestTheAuditTeamSentAnotherWay")}</Text>
      )}
      <TextInput label={auditT("whatIsNeeded")} value={title} isRequired isDisabled={write.busy}
        status={errorStatus((submitted && missing) || titleTooLong)}
        onChange={setTitle} />
      <TextArea label={auditT("details")} value={detail} isOptional isDisabled={write.busy} maxLength={TEXT_MAX}
        status={errorStatus(detailTooLong)} onChange={setDetail} />
      <DateField label={auditT("neededBy")} value={toDateValue(dueOn)} isOptional isDisabled={write.busy}
        min={earliest === undefined ? undefined : toDateValue(earliest)}
        onChange={(value) => setDueOn(value ?? "")} />
      {controls.length > 0 && (
        <Selector
          label={auditT("control")}
          labelTooltip={auditT("optionalTheControlOfThisEngagementTheRequestIs")}
          placeholder={auditT("noControl")}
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
  const { t: auditT } = useTranslation("audit-engagements");
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const write = useWrite(onAuthFailure);

  async function choose(value: File | File[] | null) {
    const chosen = Array.isArray(value) ? value[0] ?? null : value;
    setFile(chosen);
    write.setError("");
    setPreview(chosen ? previewImport(await chosen.text()) : null);
  }

  async function submit() {
    if (!preview || preview.problems.length > 0 || preview.rows.length === 0) return;
    const result = await write.run(
      (signal) => importRequests(access, engagement.id, preview.rows, signal),
      auditT("theListCouldNotBeImportedTryAgain"),
    );
    if (result) onImported(result);
  }

  const { showMissing, missingStatus } = useMissingInput(!preview ? ["file", auditT("chooseTheCSVFileOfTheRequestList")]
    : preview.problems.length > 0 ? ["file", auditT("fixTheProblemsInTheFileFirst")]
      : preview.rows.length === 0 ? ["file", auditT("theFileHasNoRequests")] : null, isOpen);
  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("importRequestList")}
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={preview && preview.rows.length > 0 ? auditT("importQuantity", { quantity: translate("counts.request", { count: preview.rows.length, value: formatCount(preview.rows.length) }) }) : auditT("import")}
      isSubmitting={write.busy}
      isDirty={file !== null}
      onMissing={showMissing}
      error={write.error || undefined}
    >
      <FormSection title={auditT("file")}>
        <Text as="p" color="secondary">{auditT("saveTheAuditorSListAsCSVWithA")}</Text>
        <FileInput label={auditT("csvFile")} status={missingStatus("file")} value={file} accept=".csv,text/csv" isDisabled={write.busy}
          onChange={(value) => void choose(value)} />
      </FormSection>
      {preview && preview.problems.length > 0 && (
        <FormSection title={auditT("problems")}>
          <DividerRows kind="log" aria-label={auditT("problemsInTheFile")}>
            {preview.problems.slice(0, 20).map((problem) => <Text key={problem}>{problem}</Text>)}
          </DividerRows>
        </FormSection>
      )}
      {preview && preview.problems.length === 0 && preview.rows.length > 0 && (
        <FormSection title={auditT("quantityToImport", { quantity: translate("counts.request", { count: preview.rows.length, value: formatCount(preview.rows.length) }) })}>
          <Rows kind="log" aria-label={auditT("requestsToImport")} listStyle="none">
            {preview.rows.slice(0, 8).map((row) => (
              <ListRow key={row.key} title={<><Text color="secondary">{row.key}</Text> <bdi>{row.title}</bdi></>}
                meta={row.auditorDueOn ? <>{auditT("neededBy")} <DateText value={row.auditorDueOn} /></> : undefined} />
            ))}
          </Rows>
          {preview.rows.length > 8 && <Text color="secondary">{auditT("counts.more", { count: preview.rows.length - 8, value: formatCount(preview.rows.length - 8) })}</Text>}
        </FormSection>
      )}
    </FormDrawer>
  );
}

type AssignmentValues = { owner: string; dueOn: string };

/** Assign an owner and an internal due date: the audit team sees neither. */
function AssignDrawer({ access, engagementId, request, isOpen, onStale, onClose, onSaved, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  request: AuditRequest;
  isOpen: boolean;
  /** A refusal can mean that the request changed: reads it again beneath the drawer, and settles either way. */
  onStale: () => Promise<unknown>;
  onClose: () => void;
  onSaved: (detail: AuditRequestDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const choosesOwner = reachesSection(access, "assignableMembers");
  const [owner, setOwner] = useState(request.owner?.id ?? "");
  const [dueOn, setDueOn] = useState(request.internalDueOn ?? "");
  /** The assignment a save was refused over; the notice takes this message's place once the newer one is read. */
  const [refusedOver, setRefusedOver] = useState<string>();
  const write = useWrite(onAuthFailure);
  const revision = `${request.owner?.id ?? ""}/${request.internalDueOn ?? ""}`;
  const newer = useNewerRecord<AssignmentValues>({
    record: { revision },
    valuesOf: () => ({ owner: request.owner?.id ?? "", dueOn: request.internalDueOn ?? "" }),
    draft: { owner, dueOn },
    fields: [
      {
        key: "owner", label: auditT("owner"),
        show: (shown) => (!shown.owner ? auditT("nobodyYet")
          : request.owner?.id === shown.owner ? <Person person={request.owner} inline /> : null),
      },
      {
        key: "dueOn", label: auditT("internalDueDate"),
        show: (shown) => (shown.dueOn ? <DateText value={shown.dueOn} /> : auditT("notSet")),
      },
    ],
    apply: (merged) => {
      setOwner(merged.owner);
      setDueOn(merged.dueOn);
    },
    isBusy: write.busy,
    hasError: write.error !== "",
    resend: () => void submit(),
  });

  async function submit() {
    setRefusedOver(undefined);
    newer.onSave();
    const saved = await write.run(
      (signal) => assignRequest(access, engagementId, request, {
        ownerMemberId: owner || null,
        internalDueOn: dueOn || null,
      }, signal).catch(async (failure: unknown) => {
        if (!(failure instanceof EngagementApiError && failure.code === "revision_changed")) throw failure;
        setRefusedOver(revision);
        await onStale();
        return "refused" as const;
      }),
      auditT("theOwnerCouldNotBeSavedTryAgain"),
    );
    if (saved === "refused") return;
    if (saved) onSaved(saved);
    else void onStale();
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("assignRequest")}
      subtitle={`${requestLabel(request)} ${request.title}`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("save")}
      isSubmitting={write.busy}
      isDirty={owner !== (request.owner?.id ?? "") || dueOn !== (request.internalDueOn ?? "")}
      error={write.error || (refusedOver === revision ? auditT("shell-home:savedChanges.decideAgain") : undefined)}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <Text as="p" color="secondary">{auditT(choosesOwner ? "theOwnerPreparesTheAnswerTheAuditTeamSees" : "theAuditTeamDoesNotSeeThisDate")}</Text>
      {choosesOwner && <PersonPicker access={access} role="operator" capability="program_management" reach="workspace" label={auditT("owner")} value={owner} isOptional
        labelTooltip={auditT("onlyProgramManagersOwnRequests")}
        knownPeople={request.owner ? [request.owner] : undefined}
        onChange={setOwner} onAuthFailure={onAuthFailure} isDisabled={write.busy} />}
      <DateField label={auditT("internalDueDate")} value={toDateValue(dueOn)} isOptional isDisabled={write.busy}
        onChange={(value) => setDueOn(value ?? "")} />
    </FormDrawer>
  );
}

/** An answer attaches one exact version, so the list and the field name it with its file. */
const versionAndFile = ({ currentVersion }: EvidenceDocument) => `v${currentVersion.version} · ${currentVersion.fileName}`;

const hasCurrentFile = ({ currentVersion }: EvidenceDocument) => !currentVersion.tombstonedAt;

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
  const { t: auditT } = useTranslation("audit-engagements");
  const [note, setNote] = useState("");
  const [reference, setReference] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const write = useWrite(onAuthFailure);
  const readsDocuments = reachesSection(access, "evidenceDocuments");
  const documentRef = useRef<HTMLDivElement>(null);
  const documents = useDocumentVersionPicker(isOpen && readsDocuments, access, onAuthFailure, {
    choosesVersion: false,
    documentDetail: versionAndFile,
    isOffered: hasCurrentFile,
  });
  const attachment = documents.selectedChoice;
  const missing = note.trim() ? undefined : auditT("writeWhatTheAnswerIs");
  const noteTooLong = tooLongText(note, TEXT_MAX);
  const referenceTooLong = tooLongText(reference, REFERENCE_MAX);

  async function submit() {
    setSubmitted(true);
    if (missing || noteTooLong || referenceTooLong) return;
    const saved = await write.run(
      (signal) => prepareAnswer(access, engagementId, request.id, {
        note: note.trim(),
        ...(reference.trim() ? { sourceReference: reference.trim() } : {}),
        ...(attachment ? { attachment: { documentId: attachment.documentId, version: attachment.version } } : {}),
      }, signal),
      auditT("theAnswerCouldNotBeSavedTryAgain"),
    );
    if (saved) onSaved(saved);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("prepareAnswer")}
      subtitle={`${requestLabel(request)} ${request.title}`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("saveAnswer")}
      isSubmitting={write.busy}
      isDirty={note !== "" || reference !== "" || attachment !== null}
      error={write.error || undefined}
    >
      <Text as="p" color="secondary">{auditT("theAuditTeamSeesTheAnswerOnlyOnceSent")}</Text>
      <TextArea label={auditT("answer")} value={note} isRequired isDisabled={write.busy} maxLength={TEXT_MAX}
        status={errorStatus((submitted && missing) || noteTooLong)} onChange={setNote} />
      <TextInput label={auditT("linkOrReference")} value={reference} isOptional isDisabled={write.busy}
        labelTooltip={auditT("whereTheAuditTeamFindsItSuchAsAn")} status={errorStatus(referenceTooLong)}
        onChange={setReference} />
      {readsDocuments && (
        <ContentStack containerRef={documentRef} tabIndex={-1}>
          <DocumentSearchField picker={documents} containerRef={documentRef} label={auditT("evidenceDocument")} isOptional isDisabled={write.busy} />
        </ContentStack>
      )}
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
  const { t: auditT } = useTranslation("audit-engagements");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const write = useWrite(onAuthFailure);
  const missing = reason.trim() ? undefined : auditT("sayWhatIsMissing");
  const tooLong = tooLongText(reason, TEXT_MAX);

  async function submit() {
    setSubmitted(true);
    if (missing || tooLong) return;
    const saved = await write.run(
      (signal) => decideAnswer(access, engagementId, request.id, answer.id, { decision: "returned", reason: reason.trim() }, signal),
      auditT("theAnswerCouldNotBeReturnedTryAgain"),
    );
    if (saved) onSaved(saved);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("returnAnswer")}
      subtitle={`${requestLabel(request)} ${request.title}`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("returnAnswer")}
      isSubmitting={write.busy}
      isDirty={reason !== ""}
      error={write.error || undefined}
    >
      <TextArea label={auditT("whatIsMissing")} value={reason} isRequired isDisabled={write.busy} maxLength={TEXT_MAX}
        status={errorStatus((submitted && missing) || tooLong)} onChange={setReason} />
    </FormDrawer>
  );
}

function AnswerBlock({ engagementId, request, answer }: { engagementId: string; request: AuditRequest; answer: AuditRequestAnswer }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <TightStack>
      <WrittenText>{answer.note}</WrittenText>
      {answer.sourceReference && (
        <ReferenceText
          value={answer.sourceReference}
          plain={<Text color="secondary">{answer.sourceReference}</Text>}
        />
      )}
      {answer.attachment && (
        <Link href={answerAttachmentHref(engagementId, request.id, answer.id)} download>
          {auditT("documentAttachment", { title: answer.attachment.title, version: inlineCount(answer.attachment.version) })}
        </Link>
      )}
      <Text type="supporting" color="secondary">
        <InlineFacts items={[
          <>{auditT("preparedBy")} <PersonNameText name={personName(answer.preparedBy)} /></>,
          answer.sentAt
            ? (answer.singleOperator || !answer.sentBy
              ? <>{auditT("sent")} <DateText value={answer.sentAt} withTime /> {auditT("byThePersonWhoPreparedIt")}</>
              : <>{auditT("sentBy")} <PersonNameText name={personName(answer.sentBy)} /> <DateText value={answer.sentAt} withTime /></>)
            : answer.discardedAt ? auditT("discarded") : auditT("notSentYet"),
        ]} />
      </Text>
      {answer.decision === "accepted" || answer.decision === "returned"
        ? <AuditRequestStateText state={answer.decision} /> : null}
      {answer.decision === "returned" && answer.decisionReason && (
        <Text color="secondary">{auditT("returnedReason", { reason: answer.decisionReason })}</Text>
      )}
    </TightStack>
  );
}

function Thread({ title, messageLabel, thread, detail, canPost, onPost, busy, body, onBodyChange }: {
  title: string;
  messageLabel: string;
  thread: AuditRequestThread;
  detail: AuditRequestDetail;
  canPost: boolean;
  onPost: (thread: AuditRequestThread, body: string) => Promise<boolean>;
  busy: boolean;
  /** The unsent message, held by the panel so that closing it can ask first. */
  body: string;
  onBodyChange: (body: string) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const messages = detail.messages.filter((message) => message.thread === thread);
  const tooLong = tooLongText(body, TEXT_MAX);
  return (
    <PeekBlock title={title}>
      <ContentStack>
        {messages.length === 0 ? (
          <OcEmptyState variant="first-use">{auditT("noMessagesYet")}</OcEmptyState>
        ) : (
          <DividerRows kind="log" aria-label={title}>
            {messages.map((message) => (
              <TightStack key={message.id}>
                <InlineFacts items={[<Person person={message.author} inline size="supporting" />, <DateText value={message.postedAt} withTime />]} />
                <WrittenText>{message.body}</WrittenText>
              </TightStack>
            ))}
          </DividerRows>
        )}
        {canPost && (
          <TightStack>
            <TextArea label={messageLabel} value={body}
              isDisabled={busy} onChange={onBodyChange} maxLength={TEXT_MAX} status={errorStatus(tooLong)} />
            <InlineRow>
              <Button label={auditT("post")} variant="secondary" isDisabled={busy || !body.trim() || tooLong !== undefined}
                onClick={() => void onPost(thread, body.trim()).then((posted) => { if (posted) onBodyChange(""); })} />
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
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const key = auditEngagementKeys.request(access, engagement.id, request.id);
  const detail = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readRequest(engagement.id, request.id, withRequestTimeout(signal)),
  });
  const [drawer, setDrawer] = useState<"assign" | "answer" | "return" | "withdraw" | null>(null);
  const [onlyOperator, setOnlyOperator] = useState(false);
  const [message, setMessage] = useState("");
  const [note, setNote] = useState("");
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
    // A refusal can mean that the request or who may act on it changed.
    else void detail.refetch();
  }

  async function post(thread: AuditRequestThread, body: string) {
    const next = await write.run(
      (signal) => postRequestMessage(access, engagement.id, request.id, { thread, body }, signal),
      auditT("theMessageCouldNotBePostedTryAgain"),
    );
    if (!next) return false;
    queryClient.setQueryData(key, next);
    onChanged();
    return true;
  }

  const unsaved = useUnsavedText(Boolean(message.trim() || note.trim()), requestLabel(current), { isSaving: write.busy });
  const waiting = isWaitingOnOrganization(current);
  const canAnswer = operator && !locked && (current.state === "open" || current.state === "returned");
  const canDecide = !operator && !locked && current.state === "submitted" && lastSent !== undefined;
  // While an answer waits for its decision the audit team accepts or returns it; withdrawing sits
  // apart from those two choices.
  const canWithdraw = !operator && !locked && isActive(current) && current.state !== "submitted";
  const canSend = operator && !locked && pending !== undefined;
  const hasActions = (operator && !locked && waiting) || canAnswer || canSend || canWithdraw || canDecide;
  const ownPending = pending !== undefined && pending.preparedBy.id === access.memberId;
  const sendsAlone = ownPending && onlyOperator && !shown?.anotherSender;
  const onlyOperatorRef = useRef<HTMLInputElement>(null);
  const { showMissing, missingStatus } = useMissingInput(
    ownPending && !sendsAlone && !shown?.anotherSender ? ["onlyOperator", auditT("confirmNobodyElseCanSendIt")] : null,
    pending?.id,
  );

  return (
    <>
      <InfoDrawer
        title={`${requestLabel(current)} ${current.title}`}
        subtitle={engagement.title}
        isOpen
        onClose={() => unsaved.guard(onClose)}
        isBusy={write.busy}
        footer={hasActions ? (
          <>
            {operator && !locked && waiting && <Button label={auditT("assign")} variant="secondary" onClick={() => setDrawer("assign")} />}
            {canAnswer && <Button label={auditT("prepareAnswer")} variant="primary" onClick={() => setDrawer("answer")} />}
            {operator && !locked && pending && (
              <>
                <Button label={auditT("discardAnswer")} variant="secondary" isDisabled={write.busy}
                  onClick={() => void act((signal) => discardAnswer(access, engagement.id, request.id, pending.id, signal),
                    auditT("answerDiscarded"), auditT("theAnswerCouldNotBeDiscardedTryAgain"))} />
                <Button label={auditT("sendToAuditTeam")} variant="primary" isLoading={write.busy}
                  // With another sender, the line under the answer says who sends it; no field can change that.
                  isDisabled={ownPending && (!shown || Boolean(shown.anotherSender))}
                  onClick={showMissing ? () => {
                    showMissing();
                    onlyOperatorRef.current?.focus();
                  } : () => void act((signal) => sendAnswer(access, engagement.id, request.id, pending.id, sendsAlone, signal),
                    auditT("answerSentToTheAuditTeam"), auditT("theAnswerCouldNotBeSentTryAgain"))} />
              </>
            )}
            {canWithdraw && (
              <Button label={auditT("withdraw")} variant="secondary" isDisabled={write.busy}
                onClick={() => { write.setError(""); setDrawer("withdraw"); }} />
            )}
            {canDecide && lastSent && (
              <>
                <Button label={auditT("return")} variant="secondary" onClick={() => setDrawer("return")} />
                <Button label={auditT("accept")} variant="primary" isLoading={write.busy}
                  onClick={() => void act((signal) => decideAnswer(access, engagement.id, request.id, lastSent.id, { decision: "accepted" }, signal),
                    auditT("answerAccepted"), auditT("theAnswerCouldNotBeAcceptedTryAgain"))} />
              </>
            )}
          </>
        ) : undefined}
      >
        <PeekBlock>
          <Facts
            placement="peek"
            items={[
              { label: auditT("state"), value: <AuditRequestStateText state={current.state} /> },
              { label: auditT("neededBy"), value: current.auditorDueOn
                ? <NeededBy date={current.auditorDueOn} state={current.dueState} hasLabel={false} /> : undefined },
              ...(operator ? [
                { label: auditT("owner"), value: current.owner
                  ? <Person person={current.owner} inline /> : isActive(current) ? auditT("noOwner") : undefined },
                { label: auditT("internalDue"), value: current.internalDueOn
                  ? <DueText date={current.internalDueOn} state={current.internalDueState} /> : undefined },
              ] : []),
              { label: auditT("control"), value: current.controlTitle ?? undefined },
              { label: auditT("sample"), value: current.sampleLabel ?? undefined },
              { label: auditT("requested"), value: <InlineFacts items={[<Person person={current.requestedBy} inline />, <DateText value={current.requestedAt} withTime />]} /> },
              ...(operator && current.importKey ? [{ label: auditT("listKey"), value: current.importKey }] : []),
            ]}
          />
        </PeekBlock>
        {current.detail && (
          <PeekBlock title={auditT("details")}>
            <WrittenText>{current.detail}</WrittenText>
          </PeekBlock>
        )}
        {unsaved.dialog}
        {write.error && <Banner status="error" title={write.error} />}
        {detail.isError && <PageFailure kind="load" title={auditT("theRequestCouldNotBeLoaded")} onRetry={() => void detail.refetch()} />}
        {!shown && !detail.isError && <RegionSkeleton label={auditT("loadingRequest")} rows={3} />}
        {shown && (
          <>
            {visibleAnswers.length > 0 && (
              <PeekBlock title={auditT("answers")}>
                <DividerRows kind="log" aria-label={auditT("answers")}>
                  {visibleAnswers.map((answer) => (
                    <AnswerBlock key={answer.id} engagementId={engagement.id} request={current} answer={answer} />
                  ))}
                </DividerRows>
                {operator && !locked && ownPending && (shown.anotherSender ? (
                  <Text as="p" color="secondary">{auditT("anotherPersonSendsYourAnswer")}</Text>
                ) : (
                  <CheckboxInput ref={onlyOperatorRef} label={auditT("nobodyElseCanSendIt")} value={onlyOperator} onChange={setOnlyOperator}
                    status={missingStatus("onlyOperator")}
                    description={auditT("sendTheAnswerYouPreparedYourselfTheAuditTeam")} />
                ))}
              </PeekBlock>
            )}
            <Thread title={operator ? auditT("withTheAuditTeam") : auditT("withTheOrganization")}
              messageLabel={operator ? auditT("messageToTheAuditTeam") : auditT("messageToTheOrganization")}
              body={message} onBodyChange={setMessage} thread="shared" detail={shown} canPost={!locked && isActive(current)}
              onPost={post} busy={write.busy} />
            {operator && (
              <Thread title={auditT("internal")} messageLabel={auditT("internalNote")} body={note} onBodyChange={setNote} thread="internal" detail={shown} canPost={!locked && isActive(current)} onPost={post} busy={write.busy} />
            )}
          </>
        )}
      </InfoDrawer>
      <ConfirmDialog
        isOpen={drawer === "withdraw"}
        title={auditT("withdrawValue", { value: current.title })}
        description={auditT("withdrawRequestNotice")}
        actionLabel={auditT("withdraw")}
        actionVariant="destructive"
        isBusy={write.busy}
        error={write.error || undefined}
        onClose={() => setDrawer(null)}
        onConfirm={() => void act((signal) => withdrawRequest(access, engagement.id, request.id, signal),
          auditT("requestWithdrawn"), auditT("theRequestCouldNotBeWithdrawnTryAgain"))}
      />
      {drawer === "assign" && (
        <AssignDrawer access={access} engagementId={engagement.id} request={current} isOpen onClose={() => setDrawer(null)}
          onStale={() => detail.refetch()}
          onAuthFailure={onAuthFailure} onSaved={(next) => saved(next, auditT("requestAssigned"))} />
      )}
      {drawer === "answer" && (
        <AnswerDrawer access={access} engagementId={engagement.id} request={current} isOpen onClose={() => setDrawer(null)}
          onAuthFailure={onAuthFailure} onSaved={(next) => saved(next, auditT("answerSaved"))} />
      )}
      {drawer === "return" && lastSent && (
        <ReturnDrawer access={access} engagementId={engagement.id} request={current} answer={lastSent} isOpen
          onClose={() => setDrawer(null)} onAuthFailure={onAuthFailure} onSaved={(next) => saved(next, auditT("answerReturned"))} />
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
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const listKey = auditEngagementKeys.requests(access, engagement.id);
  const list = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) => listRequests(engagement.id, withRequestTimeout(signal)),
  });
  const [drawer, setDrawer] = useState<"new" | "import" | "starter" | null>(null);
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const openId = new URLSearchParams(search).get("request");
  // The open request lives in the URL, so My work and notifications link to it and a copied link shows it.
  const setOpenId = (id: string | null) => {
    const params = new URLSearchParams(search);
    if (id) params.set("request", id);
    else params.delete("request");
    onNavigateSearch(`?${params.toString()}`, { replace: id === null, settled: true });
  };
  const [chosenFilter, setFilter] = useState<Filter>();
  const [linkedId] = useState(openId);
  const operator = access.role === "operator";
  const requests = list.data?.requests ?? [];
  const counts = { open: 0, answered: 0, closed: 0, all: requests.length };
  const narrow = useIsNarrow();
  for (const request of requests) counts[filterOf(request)] += 1;
  // Until the reader chooses, the list shows the group of the request a link opened, else the first group with work in it.
  const linked = requests.find((request) => request.id === linkedId);
  const firstGroups = operator ? ["open", "answered", "closed"] as const : ["answered", "open", "closed"] as const;
  const filter = chosenFilter ?? (linked ? filterOf(linked) : firstGroups.find((group) => counts[group] > 0) ?? "open");
  const filterOptions: { value: Filter; label: string }[] = [
    { value: "open", label: auditT("filterCount", { label: operator ? auditT("open") : auditT("waiting"), value: inlineCount(counts.open) }) },
    { value: "answered", label: auditT("filterCount", { label: operator ? auditT("withAuditor") : auditT("toReview"), value: inlineCount(counts.answered) }) },
    { value: "closed", label: auditT("closedClosed", { closed: inlineCount(counts.closed) }) },
    { value: "all", label: auditT("allAll", { all: inlineCount(counts.all) }) },
  ];
  const chooseFilter = (value: string | null) =>
    setFilter(value === "answered" || value === "closed" || value === "all" ? value : "open");
  const overdue = requests.filter((request) => request.dueState === "overdue"
    || (operator && request.internalDueState === "overdue")).length;
  const overdueCount = overdue > 0 && (
    <Text color="secondary" hasTabularNumbers>{translate("counts.overdueRequest", { count: overdue, value: formatCount(overdue) })}</Text>
  );
  const shown = filter === "all" ? requests : requests.filter((request) => filterOf(request) === filter);
  const open = requests.find((request) => request.id === openId);
  const refresh = () => void queryClient.invalidateQueries({ queryKey: listKey });
  const existingKeys = useMemo(
    () => new Set(requests.flatMap((request) => (request.importKey ? [request.importKey] : []))),
    [requests],
  );

  return (
    <Region
      title={auditT("requests")}
      isDescriptionShown
      headingId="engagement-requests-heading"
      level={2}
      description={operator
        ? auditT(!engagement.releasedAt ? "theAuditTeamSeesTheseOnceYouRelease" : "whatTheAuditTeamAskedForAssignEachRequest")
        : auditT("whatYouAskedTheOrganizationForAcceptAnAnswer")}
      actions={!locked ? (
        <>
          {operator && <Button label={auditT("addFromStarterList")} variant="secondary" onClick={() => setDrawer("starter")} />}
          {operator && <Button label={auditT("importList")} variant="secondary" onClick={() => setDrawer("import")} />}
          <Button label={operator ? auditT("recordRequest") : auditT("askForSomething")} variant="secondary" onClick={() => setDrawer("new")} />
        </>
      ) : undefined}
    >
      {list.isPending && <RegionSkeleton label={auditT("loadingRequests")} rows={3} />}
      {list.isError && <PageFailure kind="load" title={auditT("requestsCouldNotBeLoaded")} onRetry={() => void list.refetch()} />}
      {list.data && (requests.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={auditT("noRequestsYet")}
          description={operator
            ? auditT("startFromAListOfWhatAuditorsCommonlyAsk")
            : auditT("askTheOrganizationForWhatYouNeedToSee")}
        />
      ) : (
        <ContentStack>
          {/* Four counted choices do not fit side by side on a phone, so they become a dropdown there, with the overdue
              count under it: beside a labelled dropdown it has no line to sit on. */}
          {narrow ? (
            <TightStack>
              <Selector label={auditT("showRequests")} options={filterOptions} value={filter} onChange={chooseFilter} />
              {overdueCount}
            </TightStack>
          ) : (
            <InlineRow>
              <SegmentedControl label={auditT("showRequests")} value={filter} onChange={chooseFilter}>
                {filterOptions.map((option) => (
                  <SegmentedControlItem key={option.value} value={option.value} label={option.label} />
                ))}
              </SegmentedControl>
              {overdueCount}
            </InlineRow>
          )}
          {shown.length === 0 ? (
            <Text color="secondary">{auditT("noRequestsHere")}</Text>
          ) : (
            <RequestsTable requests={shown} engagementId={engagement.id} operator={operator} hidesPlainOpen={operator && filter === "open"}
              openId={openId} onOpen={setOpenId} />
          )}
        </ContentStack>
      ))}
      {open && (
        <RequestPanel key={open.id} access={access} engagement={engagement} request={open} locked={locked}
          onClose={() => setOpenId(null)} onChanged={refresh} onAuthFailure={onAuthFailure} />
      )}
      {drawer === "new" && (
        <NewRequestDrawer access={access} engagement={engagement} controls={controls} isOpen
          onClose={() => setDrawer(null)} onAuthFailure={onAuthFailure}
          onCreated={(detail) => {
            setDrawer(null);
            toast.done(operator ? auditT("requestRecorded") : auditT("requestSent"));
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
            toast.done(auditT("quantityAdded", { quantity: translate("counts.request", { count: result.created, value: formatCount(result.created) }) }));
            refresh();
            setFilter("open");
          }} />
      )}
      {drawer === "import" && (
        <ImportDrawer access={access} engagement={engagement} isOpen onClose={() => setDrawer(null)} onAuthFailure={onAuthFailure}
          onImported={(result) => {
            setDrawer(null);
            toast.done(result.skipped > 0
              ? auditT("quantityImportedSkippedAlreadyListed", { quantity: translate("counts.request", { count: result.created, value: formatCount(result.created) }), skipped: inlineCount(result.skipped) })
              : auditT("quantityImported", { quantity: translate("counts.request", { count: result.created, value: formatCount(result.created) }) }));
            refresh();
          }} />
      )}
    </Region>
  );
}
