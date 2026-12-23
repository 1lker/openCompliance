import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { aYearFromToday } from "../shared/reviewDates";
import { ASSET_DESCRIPTION_MAX } from "../shared/limits";
import { DateField, toDateValue } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { ClassificationField, ScopeEntryField, useAssetWrite } from "./AssetFields";
import { useAssetCacheSync } from "./queries";
import { recordSystem, tagProblem, type AssetDetail } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

const NAME_MAX = 300;

type Fields = {
  name: string;
  description: string;
  ownerMemberId: string | null;
  scopeEntryId: string | null;
  classification: string[];
  reviewDueOn: string | null;
};

function blank(memberId: string): Fields {
  return {
    name: "",
    description: "",
    ownerMemberId: memberId,
    scopeEntryId: null,
    classification: [],
    reviewDueOn: aYearFromToday(),
  };
}

/** Add system (DESIGN.md pattern 2, create and edit forms, in a `FormDrawer`): a system no connector lists, with its owner, scope and review date. */
export function RecordSystemDrawer({ access, isOpen, onClose, onRecorded, onAccessChange }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onRecorded: (detail: AssetDetail) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [opened, setOpened] = useState(() => blank(access.memberId));
  const [fields, setFields] = useState(opened);
  const write = useAssetWrite(onAccessChange, { kind: "record" });
  const sync = useAssetCacheSync(access);
  const toast = useActionToast();
  const { reset } = write;

  useEffect(() => {
    if (!isOpen) return;
    const start = blank(access.memberId);
    setOpened(start);
    setFields(start);
    reset();
  }, [isOpen, access.memberId, reset]);

  const set = <K extends keyof Fields>(key: K) => (value: Fields[K]) => {
    write.clearError();
    setFields((previous) => ({ ...previous, [key]: value }));
  };

  const name = fields.name.trim();
  const description = fields.description.trim();
  const tags = tagProblem(fields.classification);
  const isDirty = (Object.keys(fields) as (keyof Fields)[])
    .some((key) => JSON.stringify(fields[key]) !== JSON.stringify(opened[key]));

  function submit() {
    if (!fields.reviewDueOn) return;
    const reviewDueOn = fields.reviewDueOn;
    void write.run(
      (requestId, signal) => recordSystem(access, {
        name,
        description: description || null,
        ownerMemberId: fields.ownerMemberId,
        scopeEntryId: fields.scopeEntryId,
        classification: fields.classification,
        reviewDueOn,
      }, requestId, signal),
      (detail) => {
        sync(detail);
        toast.done(t("added", { name: detail.asset.name }));
        onRecorded(detail);
      },
    );
  }

  const { showMissing, missingStatus } = useMissingInput(!name ? ["name", t("enterTheSystemSName")]
    : [...name].length > NAME_MAX ? ["name", t("keepTheNameToCharacters", { limit: formatCount(NAME_MAX) })]
      : [...description].length > ASSET_DESCRIPTION_MAX ? ["description", t("keepTheDescriptionToCharacters", { limit: formatCount(ASSET_DESCRIPTION_MAX) })]
        : tags ? ["classification", tags]
          : !fields.reviewDueOn ? ["review", t("chooseWhenItIsReviewedNext")] : null, isOpen);
  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={t("addSystem")}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("addSystem")}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      onMissing={showMissing}
    >
      <FormSection title={t("basics")}>
      <TextInput label={t("name")} status={missingStatus("name")} value={fields.name} onChange={set("name")} isDisabled={write.busy} isRequired />
      <TextArea label={t("description")} status={missingStatus("description")} isOptional rows={3} value={fields.description} onChange={set("description")}
        isDisabled={write.busy} />
      </FormSection>
      <FormSection title={t("ownershipAndScope")}>
      <PersonPicker access={access} role="operator" label={t("owner")} value={fields.ownerMemberId ?? ""}
        onChange={(value: string) => set("ownerMemberId")(value || null)} onAuthFailure={onAccessChange}
        isDisabled={write.busy} />
      <ScopeEntryField access={access} value={fields.scopeEntryId} onChange={set("scopeEntryId")} isDisabled={write.busy}
        onAccessChange={onAccessChange} />
      </FormSection>
      <FormSection title={t("classificationAndReview")}>
      <ClassificationField value={fields.classification} onChange={set("classification")} isDisabled={write.busy} />
      <DateField label={t("nextReview")} status={missingStatus("review")} value={toDateValue(fields.reviewDueOn ?? "")}
        onChange={(value) => set("reviewDueOn")(value ?? null)} isDisabled={write.busy} isRequired />
      </FormSection>
    </FormDrawer>
  );
}
