import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import type { ElementSize } from "@astryxdesign/core/SizeContext";
import { Selector } from "@astryxdesign/core/Selector";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import type { DocumentPin, PinChoice } from "./documentPinsTransport";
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
  /** Documents already on the control, offered first: choosing one links it with its own date and attaches nothing new. */
  attached?: readonly DocumentPin[];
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
    attached = [],
  } = props;
  const withDate = props.evidenceDate !== false;
  const picker = useDocumentVersionPicker(isOpen, access, (failure) => { onAccessError(failure); }, { initialMode });
  const containerRef = useRef<HTMLDivElement>(null);
  const [evidenceOn, setEvidenceOn] = useState<ISODateString>();
  const [submitted, setSubmitted] = useState(false);
  const [isAttachedChosen, setAttachedChosen] = useState<boolean>();
  const [pinId, setPinId] = useState("");

  useEffect(() => {
    if (isOpen) return;
    setEvidenceOn(undefined);
    setSubmitted(false);
    setAttachedChosen(undefined);
    setPinId("");
  }, [isOpen]);

  useEffect(() => setSubmitted(false), [picker.mode]);

  // What is on the control already leads, until the member picks a source or starts on another one.
  const usesAttached = withDate && attached.length > 0 && (isAttachedChosen ?? !picker.isDirty);
  const pin = attached.find((candidate) => candidate.id === pinId);
  const pinInput = useMissingInput(usesAttached && !pin ? ["pin", t("chooseADocument")] : null, isOpen);
  const upload = !usesAttached && picker.mode === "upload";
  const locked = busy || picker.uploading;
  const dateProblem = !withDate
    ? null
    : !evidenceOn || !isControlDate(evidenceOn)
      ? t("enterTheEvidenceDate")
      : periodRange && (evidenceOn < periodRange.start || evidenceOn > periodRange.end)
        ? t("enterADateWithinThisPeriod")
        : null;

  function handBack(choice: DocumentVersionChoice, source: PinSource) {
    if (props.evidenceDate === false) props.onPin(choice, source);
    else if (evidenceOn) props.onPin({ documentId: choice.documentId, version: choice.version, evidenceOn }, source);
  }

  async function submit() {
    setSubmitted(true);
    if (locked) return;
    if (usesAttached) {
      if (pin) {
        props.onPin({ documentId: pin.documentId, version: pin.version, evidenceOn: pin.evidenceOn }, { uploaded: false });
      }
      return;
    }
    if (upload) {
      const choice = await picker.uploadAndSelect(dateProblem);
      if (choice) handBack(choice, { uploaded: true });
      return;
    }
    if (dateProblem || !picker.selectedChoice) return;
    handBack(picker.selectedChoice, { uploaded: false });
  }

  const showDateField = withDate && !usesAttached && (!upload || picker.storageSetUp === true);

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
      isSubmitDisabled={!usesAttached && picker.isSubmitDisabled}
      isDirty={picker.isDirty || evidenceOn !== undefined || pinId !== ""}
      disabledReason={usesAttached ? undefined : picker.disabledReason}
      onMissing={usesAttached ? pinInput.showMissing : picker.showMissing && (() => { setSubmitted(true); picker.showMissing?.(); })}
      error={error || (upload ? picker.uploadError : null) || undefined}
    >
      <FormSection title={t("evidence")} description={note}>
      <DocumentVersionPickerFields picker={picker} containerRef={containerRef} isDisabled={busy}
        attached={withDate && attached.length > 0 ? {
          isChosen: usesAttached,
          onChoose: setAttachedChosen,
          field: (
            <Selector
              label={t("documentOnThisControl")}
              placeholder={t("chooseAnAttachedDocument")}
              value={pinId}
              onChange={(next) => setPinId(next ?? "")}
              options={attached.map((candidate) => ({
                value: candidate.id,
                label: [candidate.documentTitle, t("versionNumber", { value: candidate.version }), formatDate(candidate.evidenceOn)].join(" · "),
              }))}
              status={pinInput.missingStatus("pin")}
              isDisabled={locked}
            />
          ),
        } : undefined}>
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
