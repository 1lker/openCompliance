import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import type { FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import type { CreateFindingValidation } from "./helpers";

export interface CreateFindingFormProps {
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

/** Operator form to assign a scoped external finding to a tester and remediation owner. */
export function CreateFindingForm({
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
  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void onSubmit();
  }

  return (
    <VStack as="section" gap={4} aria-labelledby="assign-finding-heading" className="findings-form-sheet">
      <Heading level={2} id="assign-finding-heading">Assign external finding</Heading>
      <form noValidate onSubmit={handleSubmit}>
        <VStack gap={4} maxWidth="42rem">
          <TextInput
            label="Title"
            value={title}
            onChange={onTitleChange}
            isRequired
            isDisabled={busy}
            description="Concise finding title (1 to 160 characters)."
            status={submitted && validation.titleError ? { type: "error", message: validation.titleError } : undefined}
          />
          <TextArea
            label="Scope"
            value={scope}
            onChange={onScopeChange}
            isRequired
            isDisabled={busy}
            rows={4}
            maxLength={2000}
            description="Assessment boundaries and systems in scope (1 to 2,000 characters)."
            status={submitted && validation.scopeError ? { type: "error", message: validation.scopeError } : undefined}
          />
          <HStack gap={4} wrap="wrap">
            <AssignmentMemberSelector
              access={access}
              role="tester"
              label="Tester member ID"
              value={testerId}
              onChange={onTesterIdChange}
              onReturnedIdsChange={onReturnedTesterIdsChange}
              onAuthFailure={onAuthFailure}
              isRequired
              isDisabled={busy}
              width="min(100%, 20rem)"
              description="Provisioned tester in this workspace."
              status={submitted && validation.testerError ? { type: "error", message: validation.testerError } : undefined}
            />
            <AssignmentMemberSelector
              access={access}
              role="operator"
              label="Remediation owner member ID"
              value={ownerId}
              onChange={onOwnerIdChange}
              onReturnedIdsChange={onReturnedOwnerIdsChange}
              onAuthFailure={onAuthFailure}
              isRequired
              isDisabled={busy}
              width="min(100%, 20rem)"
              description="Provisioned operator in this workspace."
              status={submitted && validation.ownerError ? { type: "error", message: validation.ownerError } : undefined}
            />
          </HStack>
          {error && (
            <Text as="p" role="alert">
              <span className="workspace-action-error">{error}</span>
            </Text>
          )}
          <HStack gap={2} wrap="wrap">
            <Button
              type="submit"
              label="Create finding"
              variant="primary"
              isLoading={busy}
              isDisabled={busy}
            />
            <Button
              label="Cancel"
              variant="ghost"
              isDisabled={busy}
              onClick={onCancel}
            />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
