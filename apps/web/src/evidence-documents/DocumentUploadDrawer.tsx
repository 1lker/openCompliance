import { evidenceText } from "../evidence/messages";
import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { isControlDate } from "../controls/transport";
import { useQueryClient } from "@tanstack/react-query";
import { linkEvidenceItemDocument, type RequiredDocument } from "../evidence-items/transport";
import { DateField } from "../ui/DateField";
import { withRequestTimeout } from "../shared/timeouts";
import { invalidateAfterDocumentPin, pinFailureMessage, useDocumentPinAction } from "../controls/useDocumentPinAction";
import { ApiError } from "../shared/apiError";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  canPinDocumentToControl,
  ControlPinFields,
  pinAccessError,
  todayUtcIso,
  usePinControlChoices,
} from "./controlPinning";
import {
  acceptedFiles,
  classificationLabels,
  declaredContentType,
  formatBytes,
  uploadDocument,
  type Classification,
  type DocumentLimits,
} from "./transport";

const typeNames: Record<string, string> = {
  get "application/pdf"() { return evidenceText("evidence.pdf"); },
  get "image/png"() { return evidenceText("evidence.png"); },
  get "image/jpeg"() { return evidenceText("evidence.jpeg"); },
  get "text/plain"() { return evidenceText("evidence.plainText"); },
  get "text/csv"() { return evidenceText("evidence.csv"); },
  get "application/vnd.openxmlformats-officedocument.presentationml.presentation"() { return evidenceText("evidence.powerPoint"); },
  get "application/vnd.openxmlformats-officedocument.wordprocessingml.document"() { return evidenceText("evidence.word"); },
  get "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"() { return evidenceText("evidence.excel"); },
  get "video/mp4"() { return evidenceText("evidence.mp4Video"); },
};

const STORAGE_UNAVAILABLE = "document_storage_unavailable";

/** What each upload refusal means, by the server's reason code. */
export const uploadFailureMessages: Record<string, string> = {
  get [STORAGE_UNAVAILABLE]() { return evidenceText("evidence.documentStorageIsNotSetUpOn"); },
  get document_type_not_allowed() { return evidenceText("evidence.thisFileTypeIsNotAccepted"); },
  get document_too_large() { return evidenceText("evidence.thisFileIsLargerThanTheUpload"); },
  get document_hash_mismatch() { return evidenceText("evidence.theFileChangedWhileUploadingChooseIt"); },
  get document_empty() { return evidenceText("evidence.thisFileIsEmpty"); },
  get document_access_denied() { return evidenceText("evidence.yourRoleCannotUploadDocuments"); },
};

export type UploadTarget = { kind: "new"; item?: RequiredDocument } | { kind: "version"; documentId: string; title: string };

type StoredUpload = { documentId: string; title: string; version: number };

export function allowedTypesText(limits: DocumentLimits): string {
  return limits.contentTypes.map((type) => typeNames[type] ?? type).join(", ");
}

function titleFromFile(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(0, dot) : name;
}

export function DocumentUploadDrawer({ access, limits, target, onClose, onUploaded, onStorageUnavailable, onAccessChange }: {
  access: WorkspaceAccess;
  /** Known once the document list has loaded; the server checks size and type either way. */
  limits: DocumentLimits | null;
  target: UploadTarget | null;
  onClose: (storedDocumentId?: string) => void;
  /** Without a message, the pin to controls already confirmed the upload. */
  onUploaded: (documentId: string, message?: string) => void;
  /** The server has no private storage after all: the page reloads and says so, instead of this form failing. */
  onStorageUnavailable: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [file, setFile] = useState<File | null>(null);
  // The file field drops a type it does not accept and reports no file, so the drawer remembers that one was tried.
  const [typeRefused, setTypeRefused] = useState(false);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [ownerMemberId, setOwnerMemberId] = useState(access.memberId);
  const [controlsRequested, setControlsRequested] = useState(false);
  const [selectedControlIds, setSelectedControlIds] = useState<string[]>([]);
  const [evidenceOn, setEvidenceOn] = useState<ISODateString | undefined>(undefined);
  const [storedUpload, setStoredUpload] = useState<StoredUpload | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);
  const item = target?.kind === "new" ? target.item : undefined;
  const queryClient = useQueryClient();
  const isOpen = target !== null;
  const canPin = canPinDocumentToControl(access);

  const controlChoices = usePinControlChoices(access, isOpen && canPin && controlsRequested, onAccessChange);
  const pinAction = useDocumentPinAction({
    access,
    onAccessError: pinAccessError(onAccessChange),
    onPinned: (pin) => onUploaded(pin.documentId),
  });
  const { clear: clearPin } = pinAction;

  useEffect(() => {
    if (!isOpen) return;
    setFile(null);
    setTypeRefused(false);
    setTitle(item?.name ?? "");
    setClassification("internal");
    setOwnerMemberId(access.memberId);
    setControlsRequested(false);
    setSelectedControlIds([]);
    setEvidenceOn(item ? todayUtcIso() : undefined);
    setStoredUpload(null);
    setSubmitted(false);
    setError(null);
    clearPin();
  }, [isOpen, access.memberId, clearPin, item]);

  useEffect(() => () => controller.current?.abort(), []);

  const fileProblem = storedUpload !== null
    ? null
    : file === null
      ? typeRefused && limits ? t("evidence.upload", { value: allowedTypesText(limits) }) : t("evidence.chooseAFileToUpload")
      : file.size === 0
        ? t("evidence.thisFileIsEmpty")
        : limits !== null && file.size > limits.maxBytes
          ? t("evidence.thisFileIsTheLimitIs", { value: formatBytes(file.size), second: formatBytes(limits.maxBytes) })
          : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
            ? t("evidence.upload", { value: allowedTypesText(limits) })
            : null;
  const titleProblem = storedUpload === null && target?.kind === "new" && !title.trim() ? t("evidence.enterADocumentTitle") : null;
  const ownerProblem = storedUpload === null && target?.kind === "new" && !ownerMemberId ? t("evidence.chooseTheOwner") : null;
  const dateProblem = (item || selectedControlIds.length > 0) && (!evidenceOn || !isControlDate(evidenceOn))
    ? t("evidence.enterTheEvidenceDate")
    : null;
  const missing = fileProblem ?? titleProblem ?? ownerProblem ?? dateProblem;
  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    target,
    file && [file.name, file.size, file.type, file.lastModified],
    title.trim(),
    classification,
    ownerMemberId,
  ]));

  const linkRequest = useStableRequestId(JSON.stringify([item?.id, evidenceOn]));

  function handleSelectControls(ids: string[]) {
    setSelectedControlIds(ids);
    if (ids.length > 0 && !evidenceOn) {
      setEvidenceOn(todayUtcIso());
    }
  }

  async function submit() {
    setSubmitted(true);
    if (!target || missing || busy || pinAction.busy) return;
    if (storedUpload === null && !file) return;
    const pinTargets = selectedControlIds
      .map((id) => controlChoices.controls.find((control) => control.id === id))
      .filter((control): control is NonNullable<typeof control> => control !== undefined);
    if (selectedControlIds.length > 0 && pinTargets.length !== selectedControlIds.length) {
      setError(evidenceText("evidence.reloadTheControlsListAndChooseAgain"));
      return;
    }

    setError(null);
    let uploaded = storedUpload;
    if (uploaded === null && file) {
      setBusy(true);
      controller.current?.abort();
      const currentController = new AbortController();
      controller.current = currentController;
      try {
        const result = await uploadDocument(access, file, target.kind === "new"
          ? { kind: "new", input: { title: title.trim(), classification, ownerMemberId } }
          : { kind: "version", documentId: target.documentId }, getRequestId("document"), currentController.signal);
        if (currentController.signal.aborted) return;
        rotateRequestId();
        linkRequest.rotateRequestId();
        uploaded = {
          documentId: result.document.id,
          title: result.document.title,
          version: result.version.version,
        };
        setStoredUpload(uploaded);
      } catch (failure) {
        if (currentController.signal.aborted) return;
        if (failure instanceof ApiError && failure.status === 401) {
          onAccessChange(failure);
          return;
        }
        const reason = failure instanceof ApiError ? failure.reason : undefined;
        if (reason === STORAGE_UNAVAILABLE) {
          onStorageUnavailable();
          return;
        }
        setError((reason && uploadFailureMessages[reason]) ?? evidenceText("evidence.theDocumentCouldNotBeUploadedTry"));
        return;
      } finally {
        if (!currentController.signal.aborted) setBusy(false);
      }
    }
    if (uploaded === null) return;

    if (item && evidenceOn) {
      // A failed link keeps the exact uploaded version for a retry, even if the response was lost.
      const current = new AbortController();
      controller.current = current;
      setBusy(true);
      try {
        const { documentId, version } = uploaded;
        await linkEvidenceItemDocument(access, item.controlId, item.id, { documentId, version, evidenceOn },
          linkRequest.getRequestId("item-document"), withRequestTimeout(current.signal));
        if (current.signal.aborted) return;
        invalidateAfterDocumentPin(queryClient, access, uploaded, [item.controlId]);
        onUploaded(documentId, t("evidence.uploaded", { value: uploaded.title }));
      } catch (failure) {
        if (!current.signal.aborted && !pinAccessError(onAccessChange)(failure)) {
          setError(pinFailureMessage(failure, true));
        }
      } finally {
        if (!current.signal.aborted) setBusy(false);
      }
      return;
    }
    if (pinTargets.length > 0 && evidenceOn) {
      await pinAction.pin(
        { documentId: uploaded.documentId, version: uploaded.version, evidenceOn },
        { afterUpload: true, controls: pinTargets },
      );
      return;
    }
    onUploaded(uploaded.documentId, target.kind === "new"
      ? evidenceText("evidence.uploaded", { value: uploaded.title })
      : evidenceText("evidence.versionOfUploaded", { version: uploaded.version, second: uploaded.title }));
  }

  const isVersion = target?.kind === "version";
  const heading = isVersion ? t("evidence.uploadNewVersion") : t("evidence.uploadDocument");
  const submitLabel = storedUpload !== null
    ? t("evidence.pinToControl")
    : isVersion
      ? t("evidence.uploadVersion")
      : t("evidence.uploadDocument");
  const fileLocked = busy || pinAction.busy || storedUpload !== null;

  return (
    <FormDrawer
      inlineFooterActions="share"
      isOpen={isOpen}
      title={heading}
      subtitle={target?.kind === "version" ? target.title : item?.controlTitle}
      onClose={() => onClose(storedUpload?.documentId)}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy || pinAction.busy}
      isDirty={
        file !== null
        || title !== (item?.name ?? "")
        || classification !== "internal"
        || ownerMemberId !== access.memberId
        || selectedControlIds.length > 0
      }
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? (pinAction.error || undefined)}
    >
      <FormSection title={t("evidence.document")}>
      <FileInput
        label={t("evidence.file")}
        value={file}
        onChange={(next) => {
          const chosen = Array.isArray(next) ? next[0] ?? null : next;
          setTypeRefused(chosen === null && file === null);
          setFile(chosen);
          if (chosen && target?.kind === "new" && !title.trim()) setTitle(titleFromFile(chosen.name));
        }}
        accept={limits ? acceptedFiles(limits) : undefined}
        labelTooltip={limits ? t("evidence.upTo", { value: allowedTypesText(limits), second: formatBytes(limits.maxBytes) }) : undefined}
        status={submitted && fileProblem ? { type: "error", message: fileProblem } : undefined}
        isDisabled={fileLocked}
      />
      {target?.kind === "new" && (
        <>
          <TextInput
            label={t("evidence.title")}
            value={title}
            onChange={setTitle}
            status={submitted && titleProblem ? { type: "error", message: titleProblem } : undefined}
            isDisabled={fileLocked}
          />
          <FieldPair>
          <Selector
            label={t("evidence.classification")}
            value={classification}
            onChange={(value) => { if (value) setClassification(value as Classification); }}
            options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
              value,
              label: classificationLabels[value],
            }))}
            isDisabled={fileLocked}
          />
          <PersonPicker
            access={access}
            role="operator"
            label={t("evidence.owner")}
            value={ownerMemberId}
            onChange={setOwnerMemberId}
            onAuthFailure={onAccessChange}
            isRequired
            status={submitted && ownerProblem ? { type: "error", message: ownerProblem } : undefined}
            isDisabled={fileLocked}
          />
          </FieldPair>
        </>
      )}
      </FormSection>
      {item ? (
        <FormSection title={item.name}>
          <DateField label={t("evidence.evidenceDate")} utcSuffix={false}
            labelTooltip={t("evidence.theDateOrPeriodEndThisDocument")}
            value={evidenceOn} onChange={setEvidenceOn}
            status={submitted && dateProblem ? { type: "error", message: dateProblem } : undefined}
            isDisabled={busy} />
        </FormSection>
      ) : canPin && (
        <FormSection title={t("evidence.controls")}>
        <ControlPinFields
          label={t("evidence.pinToControls")}
          isOptional
          controls={controlChoices.controls}
          isLoading={controlChoices.isLoading}
          isLoadingAll={controlChoices.isLoadingAll}
          isDenied={controlChoices.isDenied}
          isLoadError={controlChoices.isLoadError}
          hasNextPage={controlChoices.hasNextPage}
          isFetchingNextPage={controlChoices.isFetchingNextPage}
          onOpenMenu={() => setControlsRequested(true)}
          onFetchNextPage={() => void controlChoices.fetchNextPage()}
          onRetryLoad={() => void controlChoices.refetch()}
          selectedIds={selectedControlIds}
          onSelectIds={handleSelectControls}
          evidenceOn={evidenceOn}
          onEvidenceOnChange={setEvidenceOn}
          evidenceOnProblem={submitted ? dateProblem : null}
          isDisabled={busy || pinAction.busy}
        />
        </FormSection>
      )}
    </FormDrawer>
  );
}
