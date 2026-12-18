import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { TEXT_MAX } from "../shared/limits";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { CreateFindingValidation } from "./helpers";

export interface CreateFindingFormProps {
  isOpen: boolean;
  regressionOf?: { title: string; scope: string };
  access: WorkspaceAccess;
  title: string;
  onTitleChange: (value: string) => void;
  scope: string;
  onScopeChange: (value: string) => void;
  testerId: string;
  onTesterIdChange: (value: string) => void;
  onReturnedTesterIdsChange: (ids: ReadonlySet<string>) => void;
  ownerId: string;
  onOwnerIdChange: (value: string) => void;
  onReturnedOwnerIdsChange: (ids: ReadonlySet<string>) => void;
  submitted: boolean;
  busy: boolean;
  error: string;
  validation: CreateFindingValidation;
  onAuthFailure: (error?: ApiError) => void;
  onSubmit: () => Promise<void>;
  onCancel: () => void;
}

/** Operator FormDrawer to assign a scoped external finding to a tester and remediation owner. */
export function CreateFindingForm({
  isOpen,
  regressionOf,
  access,
  title,
  onTitleChange,
  scope,
  onScopeChange,
  testerId,
  onTesterIdChange,
  onReturnedTesterIdsChange,
  ownerId,
  onOwnerIdChange,
  onReturnedOwnerIdsChange,
  submitted,
  busy,
  error,
  validation,
  onAuthFailure,
  onSubmit,
  onCancel,
}: CreateFindingFormProps) {
  const { t } = useTranslation("audit-review");
  const isDirty = title !== (regressionOf?.title ?? "") || scope !== (regressionOf?.scope ?? "") || testerId !== "" || ownerId !== "";

  return (
    <FormDrawer
      isOpen={isOpen}
      title={regressionOf ? t("recordRegression") : t("newFinding")}
      size="wide"
      onClose={onCancel}
      onSubmit={() => void onSubmit()}
      submitLabel={regressionOf ? t("recordRegression") : t("createFinding")}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={validation.missing}
      error={error || undefined}
    >
      <FormSection isDescriptionShown title={t("basics")} description={regressionOf ? t("newRegression", { title: regressionOf.title }) : undefined}>
        <TextInput
          label={t("title")}
          value={title}
          onChange={onTitleChange}
          isDisabled={busy}
          status={submitted && validation.titleError ? { type: "error", message: validation.titleError } : undefined}
        />
        <TextArea
          label={t("scope")}
          value={scope}
          onChange={onScopeChange}
          isDisabled={busy}
          rows={4}
          maxLength={TEXT_MAX}
          labelTooltip={t("whatWasTestedAndWhere")}
          status={submitted && validation.scopeError ? { type: "error", message: validation.scopeError } : undefined}
        />
      </FormSection>
      <FormSection title={t("people")}>
        <FieldPair>
          <PersonPicker
            access={access}
            role="tester"
            label={t("tester")}
            value={testerId}
            onChange={onTesterIdChange}
            onReturnedIdsChange={onReturnedTesterIdsChange}
            onAuthFailure={onAuthFailure}
            isDisabled={busy}
            status={submitted && validation.testerError ? { type: "error", message: validation.testerError } : undefined}
          />
          <PersonPicker
            access={access}
            role="operator"
            label={t("remediationOwner")}
            value={ownerId}
            onChange={onOwnerIdChange}
            onReturnedIdsChange={onReturnedOwnerIdsChange}
            onAuthFailure={onAuthFailure}
            isDisabled={busy}
            status={submitted && validation.ownerError ? { type: "error", message: validation.ownerError } : undefined}
          />
        </FieldPair>
      </FormSection>
    </FormDrawer>
  );
}
