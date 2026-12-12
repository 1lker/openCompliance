import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Code } from "@astryxdesign/core/Code";
import { FileInput } from "@astryxdesign/core/FileInput";
import { ListItem } from "@astryxdesign/core/List";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useServerError } from "../ui/feedback";
import { Actions, ContentStack, Rows, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { firstProblem } from "./formProblems";
import { WrittenText } from "../ui/WrittenText";
import { listCustodyEvidence, type EvidenceChoice, type EvidenceRequest } from "./evidenceRequestTransport";
import { EvidenceDates } from "./ManualEvidenceDetails";
import { validateEvidenceMetadata, type ManualEvidence } from "./manualEvidenceTransport";
import { isControlDate } from "./transport";
import { reachesSection } from "../workspace-session/capabilities";

type Method = "file" | "reference" | "existing";

const OPENING_CLASSIFICATION: Classification = "internal";

type SubmissionProps = {
  access: WorkspaceAccess;
  request: EvidenceRequest;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: (choice: EvidenceChoice) => void;
  onScopeError: (failure: unknown) => void;
};

function ExistingEvidence({ access, request, selected, onSelect, onScopeError }: Pick<SubmissionProps, "access" | "request" | "onScopeError"> & {
  selected: ManualEvidence | undefined;
  onSelect: (evidence: ManualEvidence) => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listCustodyEvidence(access, request.controlId, before, signal), [access, request.controlId]);
  const catalogue = useScopeRecords(read, onScopeError);
  const choices = catalogue.page?.items.filter((evidence) => evidence.controlRevision === request.controlRevision) ?? [];
  const cursor = catalogue.page?.nextBefore ?? null;
  return (
    <ContentStack>
      {choices.length ? (
        <Rows kind="log" aria-label="Existing evidence for this revision">
          {choices.map((item) => (
            <ListItem key={item.id} label={item.title} description={(
              <TightStack>
                <EvidenceDates evidence={item} />
                <Text type="supporting"><Code>{item.documentReference}</Code></Text>
                <Actions>
                  <Button label={selected?.id === item.id ? `Evidence ${item.id} chosen` : `Choose evidence ${item.id}`}
                    variant="secondary" aria-pressed={selected?.id === item.id} onClick={() => onSelect(item)} />
                </Actions>
              </TightStack>
            )} />
          ))}
        </Rows>
      ) : catalogue.page && (
        <Text as="p" color="secondary">
          {cursor !== null
            ? "No evidence for this revision on this page. Load older records to check earlier entries."
            : "No evidence is recorded on this control yet. Upload a file or reference a document kept elsewhere instead."}
        </Text>
      )}
      <ScopePageActions label="existing evidence" status={catalogue.status} hasOlder={cursor !== null}
        load={() => void catalogue.load(cursor)} />
    </ContentStack>
  );
}

/** The assignee's answer to a request: a file, a reference to a document kept elsewhere, or, for an operator, evidence already on the control. */
export default function ControlEvidenceSubmission({ access, request, busy, error, onCancel, onConfirm, onScopeError }: SubmissionProps) {
  const [method, setMethod] = useState<Method>("file");
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>(OPENING_CLASSIFICATION);
  const [reference, setReference] = useState("");
  const [digest, setDigest] = useState("");
  const [evidenceOn, setEvidenceOn] = useState<ISODateString>();
  const [coversFrom, setCoversFrom] = useState<ISODateString>();
  const [coversTo, setCoversTo] = useState<ISODateString>();
  const [existing, setExisting] = useState<ManualEvidence>();
  const [problems, setProblems] = useState<Partial<Record<string, string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const dirty = classification !== OPENING_CLASSIFICATION || Boolean(file || title || reference || digest || evidenceOn || coversFrom || coversTo || existing);
  const returned = request.status === "returned" ? request.review : undefined;

  function period() {
    if (request.period || (!coversFrom && !coversTo)) return {};
    return { coversFrom, coversTo };
  }

  function submit() {
    if (method === "existing") {
      if (!existing) setProblems({ existing: "Choose the evidence to submit." });
      else {
        serverError.submitted();
        onConfirm({ kind: "existing", evidence: existing });
      }
      return;
    }
    const next: Record<string, string> = {};
    const name = trimProgramText(title);
    if (!isValidText(name, TITLE_MAX)) next.title = "Enter a title of up to 160 characters.";
    if (!isControlDate(evidenceOn)) next.evidenceOn = "Enter the date the evidence is about.";
    const declared = period();
    if ((declared.coversFrom || declared.coversTo) && (!isControlDate(declared.coversFrom) || !isControlDate(declared.coversTo)
      || declared.coversFrom > declared.coversTo)) next.period = "Enter a period start on or before its end, or leave both empty.";
    if (method === "file" && (!file || file.size === 0)) next.file = "Choose a file to upload.";
    let metadata;
    if (method === "reference") {
      const checksum = trimProgramText(digest).toLowerCase();
      metadata = {
        title: name,
        evidenceOn: evidenceOn ?? "",
        documentReference: trimProgramText(reference),
        documentDigest: checksum ? (checksum.startsWith("sha256:") ? checksum : `sha256:${checksum}`) : null,
      };
      const failure = validateEvidenceMetadata(metadata);
      if (failure?.field === "documentReference") next.reference = failure.message;
      else if (failure?.field === "documentDigest") next.digest = failure.message;
    }
    setProblems(next);
    if (Object.keys(next).length || !evidenceOn) return;
    serverError.submitted();
    if (method === "file" && file) onConfirm({ kind: "document", file, title: name, classification, evidenceOn, ...declared });
    else if (metadata) onConfirm({ kind: "record", ...metadata, ...declared });
  }

  const status = (key: string) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <FormDrawer title="Submit evidence" subtitle={`${request.controlTitle} · Revision ${request.controlRevision}`} size="wide"
      onClose={onCancel} onSubmit={submit} submitLabel="Submit evidence" isSubmitting={busy}
      isSubmitDisabled={method === "existing" && !existing} isDirty={dirty}
      error={serverError.shown} onFormChange={serverError.edited}>
      <TightStack>
        <WrittenText as="p" weight="semibold">{request.prompt}</WrittenText>
        <Text type="supporting">Due <DateText value={request.dueOn} /></Text>
        {request.period && (
          <Text type="supporting">Covers <DateText value={request.period.start} /> – <DateText value={request.period.end} /></Text>
        )}
        {returned && (
          <WrittenText as="p" color="secondary">Returned for changes: {returned.reason}</WrittenText>
        )}
      </TightStack>
      <RadioList label="Evidence" value={method} onChange={(value) => { setMethod(value as Method); setProblems({}); }} isDisabled={busy}>
        <RadioListItem value="file" label="Upload a file" />
        <RadioListItem value="reference" label="Reference a document kept elsewhere" />
        {reachesSection(access, "controlEvidence") && <RadioListItem value="existing" label="Use evidence already on this control" />}
      </RadioList>
      {method === "existing" ? (
        <TightStack>
          <ExistingEvidence access={access} request={request} selected={existing} onSelect={setExisting} onScopeError={onScopeError} />
          {problems.existing && <Banner status="error" role="alert" title={problems.existing} />}
        </TightStack>
      ) : (
        <>
          {method === "file" && (
            <FileInput label="File" value={file} isDisabled={busy} status={status("file")}
              onChange={(next) => {
                const chosen = Array.isArray(next) ? next[0] ?? null : next;
                setFile(chosen);
                if (chosen && !title.trim()) setTitle(chosen.name.replace(/\.[^.]+$/, ""));
              }} />
          )}
          <TextInput label="Evidence title" value={title} onChange={setTitle} status={status("title")} isDisabled={busy} />
          {method === "file" && (
            <Selector label="Classification" value={classification} isDisabled={busy}
              onChange={(value) => { if (value) setClassification(value as Classification); }}
              options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({ value, label: classificationLabels[value] }))} />
          )}
          {method === "reference" && (
            <>
              <TextInput label="Document reference" description="URL, folder path, or identifier of the file kept outside Open Compliance."
                value={reference} onChange={setReference} status={status("reference")} isDisabled={busy} />
              <TextInput label="File checksum" isOptional description="64-character checksum from the file (the sha256: prefix is optional)."
                value={digest} onChange={setDigest} autoCapitalize="none" status={status("digest")} isDisabled={busy} />
            </>
          )}
          <DateField label="Evidence date" description="The day the evidence is about (today or earlier)."
            value={evidenceOn} onChange={setEvidenceOn} status={status("evidenceOn")} isDisabled={busy} />
          {!request.period && (
            <>
              <DateField label="Covers from" value={coversFrom} onChange={setCoversFrom} isOptional isDisabled={busy}
                status={status("period")} />
              <DateField label="Covers to" description="Last day of the period, when covering a date range."
                value={coversTo} onChange={setCoversTo} isOptional isDisabled={busy} />
            </>
          )}
        </>
      )}
    </FormDrawer>
  );
}
