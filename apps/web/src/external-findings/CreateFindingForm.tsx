import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { TEXT_MAX } from "../shared/limits";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { CreateFindingValidation } from "./helpers";

export interface CreateFindingFormProps {
  isOpen: boolean;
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
  const formRef = useRef<HTMLFormElement | null>(null);
  const [touched, setTouched] = useState<{ title?: boolean; scope?: boolean }>({});
  const [wasOpen, setWasOpen] = useState(isOpen);
  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) setTouched({});
  }
  const isDirty = title !== "" || scope !== "" || testerId !== "" || ownerId !== "";

  function handleSubmit() {
    void onSubmit().then(() => {
      if (!validation.isValid) {
        window.requestAnimationFrame(() => {
          formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
        });
      }
    });
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="New finding"
      subtitle="Assigns a scoped finding to an external tester and remediation owner."
      onClose={onCancel}
      onSubmit={handleSubmit}
      submitLabel="Create finding"
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      formRef={formRef}
    >
      <TextInput
        label="Title"
        value={title}
        onChange={onTitleChange}
        onBlur={() => setTouched((current) => (current.title ? current : { ...current, title: true }))}
        isDisabled={busy}
        description="Concise finding title (1 to 160 characters)."
        status={(submitted || touched.title) && validation.titleError ? { type: "error", message: validation.titleError } : undefined}
      />
      <TextArea
        label="Scope"
        value={scope}
        onChange={onScopeChange}
        onBlur={() => setTouched((current) => (current.scope ? current : { ...current, scope: true }))}
        isDisabled={busy}
        rows={4}
        maxLength={TEXT_MAX}
        description="Assessment boundaries and systems in scope (1 to 2,000 characters)."
        status={(submitted || touched.scope) && validation.scopeError ? { type: "error", message: validation.scopeError } : undefined}
      />
      <PersonPicker
        access={access}
        role="tester"
        label="Tester"
        value={testerId}
        onChange={onTesterIdChange}
        onReturnedIdsChange={onReturnedTesterIdsChange}
        onAuthFailure={onAuthFailure}
        isDisabled={busy}
        description="Provisioned tester in this workspace."
        status={submitted && validation.testerError ? { type: "error", message: validation.testerError } : undefined}
      />
      <PersonPicker
        access={access}
        role="operator"
        label="Remediation owner"
        value={ownerId}
        onChange={onOwnerIdChange}
        onReturnedIdsChange={onReturnedOwnerIdsChange}
        onAuthFailure={onAuthFailure}
        isDisabled={busy}
        description="Provisioned operator in this workspace."
        status={submitted && validation.ownerError ? { type: "error", message: validation.ownerError } : undefined}
      />
    </FormDrawer>
  );
}
