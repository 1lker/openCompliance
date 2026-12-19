import { useIsNarrow } from "../ui/breakpoints";
import { FilePlus, FilePenLine, X } from "lucide-react";
import { RowActionButton, rowActionProps } from "../ui/RowAction";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { formatInlineCount, translate } from "./labels";
import { DropdownMenu } from "@astryxdesign/core/DropdownMenu";
import { Field, type FieldStatusInput } from "@astryxdesign/core/Field";
import { Text } from "@astryxdesign/core/Text";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { DocumentSelection } from "../ui/forms/ReviewFields";
import { ContentStack } from "../ui/layout";
import type { DocumentVersionChoice } from "../controls/DocumentVersionPicker";

/** Which document slot of a vendor review is currently choosing or uploading a version. */
export type ReviewDocumentKind = "report" | "questionnaire" | "certificate";

export const reviewDocumentPickerTitles: Record<ReviewDocumentKind, string> = {
  get report() { return translate("chooseReport"); },
  get questionnaire() { return translate("chooseQuestionnaire"); },
  get certificate() { return translate("chooseCertificateDocument"); },
};

export const reviewDocumentUploadTitles: Record<ReviewDocumentKind, string> = {
  get report() { return translate("uploadReport"); },
  get questionnaire() { return translate("uploadQuestionnaire"); },
  get certificate() { return translate("uploadCertificateDocument"); },
};

function ReviewDocumentSubtitle({ upload }: { upload: boolean }) {
  const { t } = useTranslation("vendors");
  return <>{t(upload ? "uploadSubtitle" : "pickerSubtitle")}</>;
}

export const reviewDocumentPickerSubtitle = <ReviewDocumentSubtitle upload={false} />;
export const reviewDocumentUploadSubtitle = <ReviewDocumentSubtitle upload />;

/** Displays a chosen document version title and token provenance, or the empty-selection placeholder. */
export function DocumentVersionText({ value }: { value: DocumentVersionChoice | null }) {
  const { t: tVendor } = useTranslation("vendors");
  return (
    <Text color={value ? undefined : "secondary"} dir="auto">
      {value ? (
        <>
          {tVendor("version", { title: value.title, number: formatInlineCount(value.version) })}
          {value.uploadedThrough && <> {tVendor("uploaded")}<ThroughApiToken name={value.uploadedThrough} /></>}
        </>
      ) : tVendor("noDocumentChosen")}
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
  const { t: tVendor } = useTranslation("vendors");
  const narrow = useIsNarrow();
  const labelId = `${id}-label`;
  const describedBy = [description && `${id}-desc`, status?.message && `${id}-status`].filter(Boolean).join(" ");
  return (
    <Field label={label} inputID={id} labelID={labelId} isGroupLabel isOptional={isOptional} description={description}
      status={status} isDisabled={isDisabled}>
      <ContentStack role="group" aria-labelledby={labelId} aria-describedby={describedBy || undefined}>
        <DocumentSelection
          empty={!value}
          summary={<DocumentVersionText value={value} />}
          action={(
            <>
              {onUpload ? (
                <DropdownMenu
                  button={{
                    id,
                    label: value ? tVendor("changeDocument") : tVendor("addDocument"),
                    "aria-label": tVendor(value ? "changeFor" : "addFor", { label: label.toLocaleLowerCase(i18n.language) }),
                    variant: "secondary",
                    isDisabled,
                    ...rowActionProps(narrow ? value ? FilePenLine : FilePlus : undefined, tVendor(value ? "changeFor" : "addFor", { label: label.toLocaleLowerCase(i18n.language) })),
                  }}
                  alignment="end"
                  items={[
                    { label: tVendor("chooseDocument"), onClick: onChoose },
                    { label: tVendor("uploadFile"), onClick: onUpload },
                  ]}
                />
              ) : (
                <RowActionButton rowIcon={value ? FilePenLine : FilePlus} id={id} label={value ? tVendor("changeDocument") : tVendor("chooseDocument")}
                  aria-label={tVendor(value ? "changeFor" : "chooseFor", { label: label.toLocaleLowerCase(i18n.language) })}
                  variant="secondary" onClick={onChoose} isDisabled={isDisabled} />
              )}
              {value && <RowActionButton rowIcon={X} label={tVendor("clear")} aria-label={tVendor("clearField", { label: label.toLocaleLowerCase(i18n.language) })} variant="ghost" onClick={onClear} isDisabled={isDisabled} />}
            </>
          )}
        />
      </ContentStack>
    </Field>
  );
}
