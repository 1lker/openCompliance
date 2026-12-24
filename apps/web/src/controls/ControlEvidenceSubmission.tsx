import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { ListItem } from "@astryxdesign/core/List";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { classificationHelp, classificationLabels, type Classification } from "../evidence-documents/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { useFileTitle } from "./fileTitle";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useServerError } from "../ui/feedback";
import { Actions, ContentStack, Rows, TightStack } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ReferenceText } from "../ui/ReferenceText";
import { firstProblem } from "./formProblems";
import { WrittenText } from "../ui/WrittenText";
import { listCustodyEvidence, type EvidenceChoice, type EvidenceRequest } from "./evidenceRequestTransport";
import { EvidenceDates } from "./ManualEvidenceDetails";
import { validateEvidenceMetadata, type ManualEvidence } from "./manualEvidenceTransport";
import { isControlDate } from "./transport";
import { reachesSection } from "../workspace-session/capabilities";
import { uploadFailureMessages } from "../evidence-documents/uploadText";
import { MissingNote } from "../ui/forms/useMissingInput";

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
  const { t } = useTranslation("controls-frameworks");
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listCustodyEvidence(access, request.controlId, before, signal), [access, request.controlId]);
  const catalogue = useScopeRecords(read, onScopeError);
  const choices = catalogue.page?.items.filter((evidence) => evidence.controlRevision === request.controlRevision) ?? [];
  const cursor = catalogue.page?.nextBefore ?? null;
  return (
    <ContentStack>
      {choices.length ? (
        <Rows kind="log" aria-label={t("existingEvidenceForThisRevision")}>
          {choices.map((item) => (
            <ListItem key={item.id} label={<Text dir="auto">{item.title}</Text>} description={(
              <TightStack>
                <EvidenceDates evidence={item} />
                <ReferenceText value={item.documentReference} type="supporting" />
                <Actions>
                  <Button label={selected?.id === item.id ? t("evidence1Chosen", { value: item.id }) : t("chooseEvidence1", { value: item.id })}
                    variant="secondary" aria-pressed={selected?.id === item.id} onClick={() => onSelect(item)} />
                </Actions>
              </TightStack>
            )} />
          ))}
        </Rows>
      ) : catalogue.page && (
        <Text as="p" color="secondary">
          {cursor !== null
            ? t("noEvidenceForThisRevisionOnThisPage")
            : t("noEvidenceIsRecordedOnThisControlYet")}
        </Text>
      )}
      <ScopePageActions label={t("existingEvidence")} status={catalogue.status} hasOlder={cursor !== null}
        load={() => void catalogue.load(cursor)} />
    </ContentStack>
  );
}

/** The assignee's answer to a request: a file, a reference to a document kept elsewhere, or, for an operator, evidence already on the control. */
export default function ControlEvidenceSubmission({ access, request, busy, error, onCancel, onConfirm, onScopeError }: SubmissionProps) {
  const { t } = useTranslation("controls-frameworks");
  const [method, setMethod] = useState<Method>("file");
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const titleForFile = useFileTitle();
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
      if (!existing) setProblems({ existing: t("chooseTheEvidenceToSubmit") });
      else {
        serverError.submitted();
        onConfirm({ kind: "existing", evidence: existing });
      }
      return;
    }
    const next: Record<string, string> = {};
    const name = trimProgramText(title);
    if (!isValidText(name, TITLE_MAX)) next.title = t("enterATitleOfUpTo1Characters", { value: formatCount(TITLE_MAX) });
    if (!isControlDate(evidenceOn)) next.evidenceOn = t("enterTheDateTheEvidenceIsAbout");
    const declared = period();
    if ((declared.coversFrom || declared.coversTo) && (!isControlDate(declared.coversFrom) || !isControlDate(declared.coversTo)
      || declared.coversFrom > declared.coversTo)) next.period = t("enterAPeriodStartOnOrBeforeIts");
    if (method === "file" && !file) next.file = t("chooseAFileToUpload");
    else if (method === "file" && file?.size === 0) next.file = uploadFailureMessages.document_empty ?? t("chooseAFileToUpload");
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
    <FormDrawer title={t("submitEvidence")} subtitle={t("itemWithRevision", { value: request.controlTitle, second: request.controlRevision })} size="wide"
      onClose={onCancel} onSubmit={submit} submitLabel={t("submitEvidence")} isSubmitting={busy} isDirty={dirty}
      error={serverError.shown} onFormChange={serverError.edited}>
      <FormSection title={t("request")}>
      <TightStack>
        <WrittenText as="p" weight="semibold">{request.prompt}</WrittenText>
        <Text type="supporting">{t("due")} <DateText value={request.dueOn} /></Text>
        {request.period && (
          <Text type="supporting">{t("covers")} <DateText value={request.period.start} /> – <DateText value={request.period.end} /></Text>
        )}
        {returned && (
          <WrittenText as="p" color="secondary">{t("returnedForChanges")} {returned.reason}</WrittenText>
        )}
      </TightStack>
      </FormSection>
      <FormSection title={t("evidence")}>
      <RadioList label={t("evidence")} isLabelHidden value={method} onChange={(value) => { setMethod(value as Method); setProblems({}); }} isDisabled={busy}>
        <RadioListItem value="file" label={t("uploadAFile")} />
        <RadioListItem value="reference" label={t("referenceADocumentKeptElsewhere")} />
        {reachesSection(access, "controlEvidence") && <RadioListItem value="existing" label={t("useEvidenceAlreadyOnThisControl")} />}
      </RadioList>
      {method === "existing" ? (
        <TightStack>
          <ExistingEvidence access={access} request={request} selected={existing} onSelect={(evidence) => { setExisting(evidence); setProblems({}); }} onScopeError={onScopeError} />
          <MissingNote status={status("existing")} />
        </TightStack>
      ) : (
        <>
          {method === "file" && (
            <FileInput label={t("file")} value={file} isDisabled={busy} status={status("file")}
              onChange={(next) => {
                const chosen = Array.isArray(next) ? next[0] ?? null : next;
                setTitle(titleForFile(title, chosen));
                setFile(chosen);
              }} />
          )}
          <TextInput label={t("evidenceTitle")} value={title} onChange={setTitle} status={status("title")} isDisabled={busy} />
          {method === "file" && (
            <Selector label={t("classification")} value={classification} isDisabled={busy}
              description={classificationHelp(classification)}
              onChange={(value) => { if (value) setClassification(value as Classification); }}
              options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({ value, label: classificationLabels[value] }))} />
          )}
          {method === "reference" && (
            <FieldPair>
              <TextInput label={t("documentReference")} labelTooltip={t("urlFolderPathOrIdentifierOfTheFile")}
                value={reference} onChange={setReference} status={status("reference")} isDisabled={busy} />
              <TextInput label={t("fileChecksum")} isOptional labelTooltip={t("label64CharacterChecksumFromTheFileTheSha256")}
                value={digest} onChange={setDigest} autoCapitalize="none" status={status("digest")} isDisabled={busy} />
            </FieldPair>
          )}
        </>
      )}
      </FormSection>
      {method !== "existing" && (
          <FormSection title={t("period")}>
          <DateField label={t("evidenceDate")} utcSuffix={false} labelTooltip={t("todayOrEarlier")}
            value={evidenceOn} onChange={setEvidenceOn} status={status("evidenceOn")} isDisabled={busy} />
          {!request.period && (
            <FieldPair>
              <DateField label={t("coversFrom")} utcSuffix={false} value={coversFrom} onChange={setCoversFrom} isOptional isDisabled={busy}
                status={status("period")} />
              <DateField label={t("coversTo")} utcSuffix={false}
                value={coversTo} onChange={setCoversTo} isOptional isDisabled={busy} />
            </FieldPair>
          )}
          </FormSection>
      )}
    </FormDrawer>
  );
}
