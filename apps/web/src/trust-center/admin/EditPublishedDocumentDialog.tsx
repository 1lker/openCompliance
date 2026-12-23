import { DateField, toDateValue } from "../../ui/DateField";
import { formatCount, formatDate } from "../../ui/format";
import { i18n } from "../../i18n";
import { useTranslation } from "react-i18next";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { classificationLabels, type Classification } from "../../evidence-documents/transport";
import { useServerError, type FieldProblem } from "../../ui/feedback";
import { PageFailure } from "../../ui/layout";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { reachesSection } from "../../workspace-session/capabilities";
import { trustCenterKeys } from "../queries";
import { TrustCenterScopeError } from "../transport";
import {
  TRUST_CENTER_SUMMARY_MAX_CHARS,
  TRUST_CENTER_TITLE_MAX_CHARS,
  type TrustCenterDocument,
  type TrustCenterDocumentAccess,
} from "../types";
import { focusFirstInvalid } from "../../shared/formFocus";
import { mergeSavedChanges, type SavedChange, type SavedField } from "../../shared/savedChanges";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { disclosureConfirmDescription, loadAllDocumentVersions, requiresDisclosureConfirm } from "./disclosureConfirm";
import { endedDayStatus } from "./endedDay";

const translate = i18n.getFixedT(null, "trust-center");

type Field = "publicTitle" | "publicSummary";

interface FieldErrors {
  publicTitle?: string;
  publicSummary?: string;
}

export interface EditPublishedDocumentInput {
  publicTitle: string;
  publicSummary: string | null;
  /** Present only when the operator changed who can download the document. */
  access?: TrustCenterDocumentAccess;
  /** Present only when it changed; null clears the last valid day. */
  validUntil?: string | null;
  /** The operator confirmed that a non-public document becomes a public download. */
  confirmNonPublicDisclosure?: boolean;
}

/** What the form shows of the publication. Its version is not edited here, but it decides which file is confirmed. */
type FormState = {
  publicTitle: string;
  publicSummary: string;
  access: TrustCenterDocumentAccess;
  validUntil: string;
  version: number;
};

function formState(document: TrustCenterDocument): FormState {
  return {
    publicTitle: document.publicTitle,
    publicSummary: document.publicSummary ?? "",
    access: document.access ?? "public",
    validUntil: document.validUntil ?? "",
    version: document.documentVersion,
  };
}

type PendingDisclosure = { classification: Classification; input: EditPublishedDocumentInput };

function validatePublicTitle(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return translate("validation.title");
  if (/\p{Cc}/u.test(trimmed)) return translate("validation.titleCharacters");
  if ([...trimmed].length > TRUST_CENTER_TITLE_MAX_CHARS) {
    return translate("validation.titleMax", { max: formatCount(TRUST_CENTER_TITLE_MAX_CHARS) });
  }
  return undefined;
}

function validatePublicSummary(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (trimmed.includes("\0")) return translate("validation.summaryCharacters");
  if ([...trimmed].length > TRUST_CENTER_SUMMARY_MAX_CHARS) {
    return translate("validation.summaryMax", { max: formatCount(TRUST_CENTER_SUMMARY_MAX_CHARS) });
  }
  return undefined;
}

/**
 * DESIGN.md §1.6: two-field FormDialog for editing a published Trust Center document's public
 * title, optional summary and who can download it in place without withdrawing it. Opening a
 * non-public document that was shared on request to everyone asks for the publish confirmation.
 * When the publication changed after the dialog opened, nothing is saved: what was typed stays, and the newer values
 * are shown beside it.
 */
export default function EditPublishedDocumentDialog({
  access,
  document: openedDocument,
  busy,
  error,
  returnFocusFallbackRef,
  onAccessChange,
  onClose,
  onSubmit,
}: {
  access: WorkspaceAccess;
  document: TrustCenterDocument;
  busy: boolean;
  error: string;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
  /** Saves over the publication as `read`; answers with it as saved now when it changed since. */
  onSubmit: (read: TrustCenterDocument, input: EditPublishedDocumentInput) => Promise<TrustCenterDocument | undefined>;
}) {
  const { t } = useTranslation("trust-center");
  const [publishedDoc, setPublishedDoc] = useState(openedDocument);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [changedBack, setChangedBack] = useState(false);
  const [publicTitle, setPublicTitle] = useState(publishedDoc.publicTitle);
  const [publicSummary, setPublicSummary] = useState(publishedDoc.publicSummary ?? "");
  const [documentAccess, setDocumentAccess] = useState<TrustCenterDocumentAccess>(publishedDoc.access ?? "public");
  const [validUntil, setValidUntil] = useState(publishedDoc.validUntil ?? "");
  const [touchedTitle, setTouchedTitle] = useState(false);
  const [touchedSummary, setTouchedSummary] = useState(false);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const ignoringBlurRef = useRef(false);

  const firstProblem: FieldProblem<Field> | null = errors.publicTitle
    ? { field: "publicTitle", message: errors.publicTitle }
    : errors.publicSummary
      ? { field: "publicSummary", message: errors.publicSummary }
      : null;
  const serverError = useServerError(error || (changedBack ? t("failure.changedSince") : ""), firstProblem);

  const [pendingDisclosure, setPendingDisclosure] = useState<PendingDisclosure | null>(null);
  const wasBusyRef = useRef(busy);
  useEffect(() => {
    const wasBusy = wasBusyRef.current;
    wasBusyRef.current = busy;
    if ((wasBusy && !busy) || error) setPendingDisclosure(null);
  }, [busy, error]);

  // Only a change to public needs the document's classification, which its publication does not carry.
  const becomesPublic = publishedDoc.access === "on_request" && documentAccess === "public";
  const canReadDocuments = reachesSection(access, "evidenceDocuments");
  const documentQuery = useQuery({
    queryKey: trustCenterKeys.evidenceDocumentVersions(access, publishedDoc.documentId),
    queryFn: ({ signal }) => loadAllDocumentVersions(access, publishedDoc.documentId, signal),
    enabled: becomesPublic && canReadDocuments,
  });
  const latestOnAccessChangeRef = useRef(onAccessChange);
  latestOnAccessChangeRef.current = onAccessChange;
  useEffect(() => {
    if (documentQuery.error instanceof TrustCenterScopeError) latestOnAccessChangeRef.current();
  }, [documentQuery.error]);
  const classification = documentQuery.data?.detail.document.classification;
  const disabledReason = !becomesPublic || classification
    ? undefined
    : !canReadDocuments
      ? t("publish.permission")
      : documentQuery.isError
        ? t("publish.retry")
        : t("publish.waitVersions");

  useEffect(() => {
    const onPointerPress = (event: Event) => {
      const target = event.target instanceof Element ? event.target : null;
      ignoringBlurRef.current = Boolean(
        target
        && formRef.current?.contains(target)
        && target.closest("button"),
      );
    };
    const clearIgnore = () => {
      ignoringBlurRef.current = false;
    };
    document.addEventListener("pointerdown", onPointerPress, true);
    document.addEventListener("mousedown", onPointerPress, true);
    document.addEventListener("pointerup", clearIgnore, true);
    document.addEventListener("mouseup", clearIgnore, true);
    window.addEventListener("blur", clearIgnore);
    return () => {
      document.removeEventListener("pointerdown", onPointerPress, true);
      document.removeEventListener("mousedown", onPointerPress, true);
      document.removeEventListener("pointerup", clearIgnore, true);
      document.removeEventListener("mouseup", clearIgnore, true);
      window.removeEventListener("blur", clearIgnore);
    };
  }, []);

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  /** Brings the form up to date after a refused save: what the operator entered stays, and the changes are named. */
  function showSavedChanges(saved: TrustCenterDocument) {
    const fields: SavedField<FormState>[] = [
      { key: "version", label: t("document.version"), show: (values) => formatCount(values.version) },
      { key: "publicTitle", label: t("document.title"), show: (values) => values.publicTitle },
      { key: "publicSummary", label: t("document.summary"), show: (values) => values.publicSummary || t("page.empty") },
      { key: "access", label: t("document.who"), show: (values) => t(values.access === "public" ? "document.anyone" : "document.request") },
      { key: "validUntil", label: t("document.validUntil"), show: (values) => values.validUntil ? formatDate(values.validUntil) : t("page.empty") },
    ];
    const opened = formState(publishedDoc);
    const merged = mergeSavedChanges(
      opened,
      formState(saved),
      { publicTitle, publicSummary, access: documentAccess, validUntil, version: opened.version },
      fields,
    );
    setPublishedDoc(saved);
    setPublicTitle(merged.draft.publicTitle);
    setPublicSummary(merged.draft.publicSummary);
    setDocumentAccess(merged.draft.access);
    setValidUntil(merged.draft.validUntil);
    setSavedChanges(merged.changes);
    // Changed and changed back: there is nothing to name, and what was entered can be saved again.
    setChangedBack(merged.changes.length === 0);
  }

  async function save(input: EditPublishedDocumentInput) {
    serverError.submitted();
    const saved = await onSubmit(publishedDoc, input);
    if (saved) showSavedChanges(saved);
  }

  function submit() {
    if (busy || disabledReason) return;
    const nextTitleError = validatePublicTitle(publicTitle);
    const nextSummaryError = validatePublicSummary(publicSummary);
    if (nextTitleError || nextSummaryError) {
      setErrors({ publicTitle: nextTitleError, publicSummary: nextSummaryError });
      setFocusInvalid((count) => count + 1);
      return;
    }
    setErrors({});
    setSavedChanges([]);
    setChangedBack(false);
    const trimmedTitle = publicTitle.trim();
    const trimmedSummary = publicSummary.trim();
    const input: EditPublishedDocumentInput = {
      publicTitle: trimmedTitle,
      publicSummary: trimmedSummary || null,
      ...(documentAccess !== (publishedDoc.access ?? "public") ? { access: documentAccess } : {}),
      ...(validUntil !== (publishedDoc.validUntil ?? "") ? { validUntil: validUntil || null } : {}),
    };
    if (becomesPublic && classification && requiresDisclosureConfirm(classification)) {
      setPendingDisclosure({ classification, input });
      return;
    }
    void save(input);
  }

  return (
    <>
      <FormDialog
        cancelLabel={t("cancel")}
        isOpen
        title={t("document.edit")}
        subtitle={t("document.subtitle", { title: publishedDoc.documentTitle, version: formatCount(publishedDoc.documentVersion) })}
        submitLabel={t("save")}
        isSubmitting={busy}
        disabledReason={disabledReason}
        error={serverError.shown || undefined}
        formRef={formRef}
        returnFocusFallbackRef={returnFocusFallbackRef}
        onClose={onClose}
        onSubmit={submit}
      >
        {savedChanges.length > 0 && (
          <SavedChangesNotice
            changes={savedChanges}
            lastChange={publishedDoc.updatedBy && publishedDoc.updatedAt
              ? { by: publishedDoc.updatedBy, at: publishedDoc.updatedAt }
              : undefined}
          />
        )}
        <TextInput
          label={t("document.title")}
          value={publicTitle}
          hasAutoFocus
          isDisabled={busy}
          onChange={(value) => {
            setPublicTitle(value);
            setTouchedTitle(true);
            serverError.edited();
            if (errors.publicTitle) setErrors((current) => ({ ...current, publicTitle: undefined }));
          }}
          onBlur={() => {
            if (!ignoringBlurRef.current && (touchedTitle || errors.publicTitle)) {
              setErrors((current) => ({ ...current, publicTitle: validatePublicTitle(publicTitle) }));
            }
          }}
          status={errors.publicTitle ? { type: "error", message: errors.publicTitle } : undefined}
        />
        <TextArea
          label={t("document.summary")}
          value={publicSummary}
          rows={4}
          maxLength={TRUST_CENTER_SUMMARY_MAX_CHARS}
          isOptional
          isDisabled={busy}
          onChange={(value) => {
            setPublicSummary(value);
            setTouchedSummary(true);
            serverError.edited();
            if (errors.publicSummary) setErrors((current) => ({ ...current, publicSummary: undefined }));
          }}
          onBlur={() => {
            if (!ignoringBlurRef.current && (touchedSummary || errors.publicSummary)) {
              setErrors((current) => ({ ...current, publicSummary: validatePublicSummary(publicSummary) }));
            }
          }}
          status={errors.publicSummary ? { type: "error", message: errors.publicSummary } : undefined}
        />
        <RadioList
          label={t("document.who")}
          value={documentAccess}
          isDisabled={busy}
          onChange={(value) => setDocumentAccess(value as TrustCenterDocumentAccess)}
        >
          <RadioListItem value="public" label={t("document.anyone")} description={t("document.direct")} />
          <RadioListItem
            value="on_request"
            label={t("document.request")}
            description={t("document.existing")}
          />
        </RadioList>
        <DateField
          label={t("document.validUntil")}
          description={t("document.validUntilHint")}
          value={toDateValue(validUntil)}
          status={endedDayStatus(validUntil, t)}
          onChange={(value) => { setValidUntil(value ?? ""); serverError.edited(); }}
          hasClear
          isOptional
          isDisabled={busy}
        />
        {becomesPublic && documentQuery.isError && (
          <PageFailure
            kind="load"
            headingLevel={3}
            title={t("publish.versionsFailed")}
            onRetry={() => void documentQuery.refetch()}
          />
        )}
      </FormDialog>
      <OverlayPresence value={pendingDisclosure}>
        {(pending) => (
          <ConfirmDialog
            cancelLabel={t("cancel")}
            isOpen
            onClose={() => {
              if (!busy) setPendingDisclosure(null);
            }}
            title={t("publish.confirm", { classification: classificationLabels[pending.classification] })}
            description={disclosureConfirmDescription({
              documentTitle: publishedDoc.documentTitle,
              classification: pending.classification,
              version: publishedDoc.documentVersion,
              fileName: publishedDoc.fileName,
              publicTitle: pending.input.publicTitle,
              access: "public",
            })}
            actionLabel={t("publish.public")}
            actionVariant="primary"
            isBusy={busy}
            onConfirm={() => void save({ ...pending.input, confirmNonPublicDisclosure: true })}
          />
        )}
      </OverlayPresence>
    </>
  );
}
