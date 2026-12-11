import { Button } from "@astryxdesign/core/Button";
import { Field, type FieldStatusInput } from "@astryxdesign/core/Field";
import { Text } from "@astryxdesign/core/Text";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { InlineRow } from "../ui/layout";
import type { DocumentVersionChoice } from "./VendorDocumentPicker";

/** A form field that holds one exact document version and opens the document picker or inline upload to change it. */
export function DocumentField({ id, label, description, value, status, isDisabled, isLabelHidden = false, onChoose, onUpload, onClear }: {
  id: string;
  label: string;
  description?: string;
  value: DocumentVersionChoice | null;
  status?: FieldStatusInput;
  isDisabled: boolean;
  isLabelHidden?: boolean;
  onChoose: () => void;
  onUpload?: () => void;
  onClear: () => void;
}) {
  const labelId = `${id}-label`;
  const describedBy = [description && `${id}-desc`, status?.message && `${id}-status`].filter(Boolean).join(" ");
  return (
    <Field label={label} inputID={id} labelID={labelId} isGroupLabel isLabelHidden={isLabelHidden} isOptional description={description}
      status={status} isDisabled={isDisabled}>
      <InlineRow role="group" aria-labelledby={labelId} aria-describedby={describedBy || undefined}>
        <Text color={value ? undefined : "secondary"} dir="auto">
          {value ? (
            <>
              {value.title}, version {value.version}
              {value.uploadedThrough && <> · Uploaded<ThroughApiToken name={value.uploadedThrough} /></>}
            </>
          ) : "No document chosen"}
        </Text>
        <Button id={id} label={value ? "Change" : "Choose document"} aria-label={`${value ? "Change" : "Choose"} ${label.toLowerCase()}`}
          variant="secondary" onClick={onChoose} isDisabled={isDisabled} />
        {onUpload && (
          <Button label="Upload file" aria-label={`Upload ${label.toLowerCase()}`}
            variant="secondary" onClick={onUpload} isDisabled={isDisabled} />
        )}
        {value && <Button label="Clear" aria-label={`Clear ${label.toLowerCase()}`} variant="ghost" onClick={onClear} isDisabled={isDisabled} />}
      </InlineRow>
    </Field>
  );
}
