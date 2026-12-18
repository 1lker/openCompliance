import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import type { ElementSize } from "@astryxdesign/core/SizeContext";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DateField } from "../ui/DateField";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import type { PinChoice } from "./documentPinsTransport";
import {
  DocumentVersionPickerFields,
  useDocumentVersionPicker,
  type DocumentPickerMode,
  type DocumentVersionChoice,
} from "./DocumentVersionPicker";
import { isControlDate } from "./transport";

/** Whether the version the drawer hands back was uploaded by this drawer. */
export type PinSource = { uploaded: boolean };

type DocumentPinDrawerProps = {
  isOpen: boolean;
  access: WorkspaceAccess;
  onAccessError: (failure: unknown) => boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  label?: string;
  /** A reference under the title, such as the period the evidence is for. */
  subtitle?: string;
  /** One line under the section heading that says what the control keeps. */
  note?: string;
  submitLabel?: string;
  uploadSubmitLabel?: string;
  initialMode?: DocumentPickerMode;
  /** An inclusive date range the evidence date must fall inside, such as an evidence period. */
  periodRange?: { start: ISODateString; end: ISODateString };
  /** Element size for the controls inside the drawer; overlays do not inherit it from the page. */
  size?: ElementSize;
} & (
  | { evidenceDate?: true; onPin: (choice: PinChoice, source: PinSource) => void }
  | { evidenceDate: false; onPin: (choice: DocumentVersionChoice, source: PinSource) => void }
);

/**
 * Chooses one exact document version, or uploads a new file in place into Evidence documents. By
 * default it hands the version back with the date the evidence is about; with
 * `evidenceDate={false}` it only returns the chosen version, for records that point at a version
 * without a date of their own. A file it uploaded is kept while it stays open, so retrying what the
 * caller does with the version never uploads the file again.
 */
export function DocumentPinDrawer(props: DocumentPinDrawerProps) {
  const { t } = useTranslation("controls-frameworks");
  const {
    isOpen,
    access,
    onAccessError,
    busy,
    error,
    onClose,
    label = t("pinDocument"),
    subtitle,
    note = t("theControlKeepsThisExactVersionEvenAfter"),
    submitLabel = t("pinDocument"),
    uploadSubmitLabel = submitLabel === t("linkDocument") ? t("uploadAndLink") : t("uploadAndPin"),
    initialMode = "existing",
    periodRange,
    size,
  } = props;
  const withDate = props.evidenceDate !== false;
  const picker = useDocumentVersionPicker(isOpen, access, (failure) => { onAccessError(failure); }, { initialMode });
  const containerRef = useRef<HTMLDivElement>(null);
  const [evidenceOn, setEvidenceOn] = useState<ISODateString>();
  const [submitted, setSubmitted] = useState(false);

  useEffect(() => {
    if (isOpen) return;
    setEvidenceOn(undefined);
    setSubmitted(false);
  }, [isOpen]);

  useEffect(() => setSubmitted(false), [picker.mode]);

  const upload = picker.mode === "upload";
  const locked = busy || picker.uploading;
  const dateProblem = !withDate
    ? null
    : !evidenceOn || !isControlDate(evidenceOn)
      ? t("enterTheEvidenceDate")
      : periodRange && (evidenceOn < periodRange.start || evidenceOn > periodRange.end)
        ? t("enterADateWithinThisPeriod")
        : null;
  // The picker says what is missing in the document and version fields, in the words every drawer that picks a version uses.
  const existingProblem = picker.waitingForVersions ? null : picker.disabledReason ?? dateProblem;
  const missing = upload ? picker.uploadMissing ?? dateProblem : existingProblem;

  function handBack(choice: DocumentVersionChoice, source: PinSource) {
    if (props.evidenceDate === false) props.onPin(choice, source);
    else if (evidenceOn) props.onPin({ documentId: choice.documentId, version: choice.version, evidenceOn }, source);
  }

  async function submit() {
    setSubmitted(true);
    if (locked) return;
    if (upload) {
      const choice = await picker.uploadAndSelect(dateProblem);
      if (choice) handBack(choice, { uploaded: true });
      return;
    }
    if (existingProblem || picker.waitingForVersions || !picker.selectedChoice) return;
    handBack(picker.selectedChoice, { uploaded: false });
  }

  const isSubmitDisabled = (!upload && picker.waitingForVersions) || (upload && picker.storageSetUp !== true);
  const showDateField = withDate && (!upload || picker.storageSetUp === true);

  return (
    <FormDrawer
      isOpen={isOpen}
      title={label}
      subtitle={subtitle}
      size="wide"
      controlSize={size}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={upload ? uploadSubmitLabel : submitLabel}
      isSubmitting={locked}
      isSubmitDisabled={isSubmitDisabled}
      isDirty={picker.isDirty || evidenceOn !== undefined}
      disabledReason={submitted && missing && !isSubmitDisabled ? missing : undefined}
      error={error || (upload ? picker.uploadError : null) || undefined}
    >
      <FormSection title={t("document")} description={note}>
      <DocumentVersionPickerFields picker={picker} containerRef={containerRef} isDisabled={busy}
        documentProblem={submitted && !picker.documentId ? picker.disabledReason : null}>
        {showDateField && (
          <DateField
            label={t("evidenceDate")} utcSuffix={false}
            labelTooltip={periodRange ? undefined : t("theDateOrPeriodEndThisEvidenceCovers")}
            value={evidenceOn}
            onChange={setEvidenceOn}
            status={submitted && dateProblem ? { type: "error", message: dateProblem } : undefined}
            isDisabled={locked}
          />
        )}
      </DocumentVersionPickerFields>
      </FormSection>
    </FormDrawer>
  );
}
