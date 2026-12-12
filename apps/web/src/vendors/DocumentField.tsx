import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu } from "@astryxdesign/core/DropdownMenu";
import { Field, type FieldStatusInput } from "@astryxdesign/core/Field";
import { Text } from "@astryxdesign/core/Text";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { ContentStack, RowWithAction } from "../ui/layout";
import type { DocumentVersionChoice } from "../controls/DocumentVersionPicker";

/** Which document slot of a vendor review is currently choosing or uploading a version. */
export type ReviewDocumentKind = "report" | "questionnaire" | "certificate";

export const reviewDocumentPickerTitles: Record<ReviewDocumentKind, string> = {
  report: "Choose report",
  questionnaire: "Choose questionnaire",
  certificate: "Choose certificate document",
};

export const reviewDocumentUploadTitles: Record<ReviewDocumentKind, string> = {
  report: "Upload report",
  questionnaire: "Upload questionnaire",
  certificate: "Upload certificate document",
};

export const reviewDocumentPickerSubtitle = "The review points at this exact version and never copies it.";
export const reviewDocumentUploadSubtitle = "Stored in Evidence documents and attached to this review.";

/** Displays a chosen document version title and token provenance, or the empty-selection placeholder. */
export function DocumentVersionText({ value }: { value: DocumentVersionChoice | null }) {
  return (
    <Text color={value ? undefined : "secondary"} dir="auto">
      {value ? (
        <>
          {value.title}, version {value.version}
          {value.uploadedThrough && <> · Uploaded<ThroughApiToken name={value.uploadedThrough} /></>}
        </>
      ) : "No document chosen"}
    </Text>
  );
}

/** A form field that holds one exact document version and opens the document picker or inline upload to change it. */
export function DocumentField({ id, label, description, isOptional = true, value, status, isDisabled, onChoose, onUpload, onClear }: {
  id: string;
  label: string;
  description?: string;
  isOptional?: boolean;
  value: DocumentVersionChoice | null;
  status?: FieldStatusInput;
  isDisabled: boolean;
  onChoose: () => void;
  onUpload?: () => void;
  onClear: () => void;
}) {
  const labelId = `${id}-label`;
  const describedBy = [description && `${id}-desc`, status?.message && `${id}-status`].filter(Boolean).join(" ");
  return (
    <Field label={label} inputID={id} labelID={labelId} isGroupLabel isOptional={isOptional} description={description}
      status={status} isDisabled={isDisabled}>
      <ContentStack role="group" aria-labelledby={labelId} aria-describedby={describedBy || undefined}>
        <RowWithAction
          summary={<DocumentVersionText value={value} />}
          action={(
            <>
              {onUpload ? (
                <DropdownMenu
                  button={{
                    id,
                    label: value ? "Change document" : "Add document",
                    "aria-label": `${value ? "Change" : "Add"} document for ${label.toLowerCase()}`,
                    variant: "secondary",
                    isDisabled,
                  }}
                  alignment="end"
                  items={[
                    { label: "Choose document", onClick: onChoose },
                    { label: "Upload file", onClick: onUpload },
                  ]}
                />
              ) : (
                <Button id={id} label={value ? "Change document" : "Choose document"}
                  aria-label={`${value ? "Change" : "Choose"} document for ${label.toLowerCase()}`}
                  variant="secondary" onClick={onChoose} isDisabled={isDisabled} />
              )}
              {value && <Button label="Clear" aria-label={`Clear ${label.toLowerCase()}`} variant="ghost" onClick={onClear} isDisabled={isDisabled} />}
            </>
          )}
        />
      </ContentStack>
    </Field>
  );
}
