import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlApiError, isControlDate, type Control, type ControlDefinition } from "./transport";

function validText(value: string, limit: number) {
  return !value.includes("\0") && [...value].length <= limit;
}

function createFailure(failure: unknown) {
  if (failure instanceof ControlApiError) {
    if (failure.status === 404) return "The selected owner is unavailable. Choose an active operator.";
    if (failure.code === "exclusion_rationale_required") return "Enter a rationale for excluding this control.";
    if (failure.code === "request_id_reused") return "This request conflicts with an existing control. Edit the definition or cancel.";
    if (failure.status === 400) return "Review the control definition and try again.";
  }
  return "Could not save this control. Try again.";
}

export default function CreateControlForm({
  access,
  onAccessChange,
  save,
  onSaved,
  onCancel,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  save: (definition: ControlDefinition, requestId: string) => Promise<Control | undefined>;
  onSaved: (control: Control) => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = useState("");
  const [objective, setObjective] = useState("");
  const [scope, setScope] = useState("");
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [applicability, setApplicability] = useState<ControlDefinition["applicability"]>("applicable");
  const [rationale, setRationale] = useState("");
  const [reviewDate, setReviewDate] = useState<ISODateString>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef(false);
  const prior = useRef<{ key: string; id: string } | undefined>(undefined);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    const definition = {
      title: title.trim(),
      objective: objective.trim(),
      scope: scope.trim(),
      ownerMemberId,
      applicability,
      applicabilityRationale: rationale.trim() || null,
      nextReviewOn: reviewDate ?? "",
    } satisfies ControlDefinition;
    if (!definition.title || !validText(definition.title, 160)) {
      setError("Enter a title of up to 160 characters.");
      return;
    }
    if (!definition.objective || !validText(definition.objective, 2_000)) {
      setError("Enter an objective of up to 2,000 characters.");
      return;
    }
    if (!definition.scope || !validText(definition.scope, 2_000)) {
      setError("Enter a scope of up to 2,000 characters.");
      return;
    }
    if (!isValidMemberId(ownerMemberId)) {
      setError("Select an active operator as the control owner.");
      return;
    }
    if (applicability === "excluded" && !definition.applicabilityRationale) {
      setError("Enter a rationale for excluding this control.");
      return;
    }
    if (!validText(definition.applicabilityRationale ?? "", 2_000)) {
      setError("Use up to 2,000 characters for the rationale.");
      return;
    }
    if (!isControlDate(definition.nextReviewOn)) {
      setError("Enter a valid next review date.");
      return;
    }

    const key = JSON.stringify(definition);
    if (prior.current?.key !== key) {
      const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
      prior.current = { key, id };
    }
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      const created = await save(definition, prior.current.id);
      if (created) onSaved(created);
    } catch (failure) {
      setError(createFailure(failure));
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return (
    <VStack as="section" aria-labelledby="create-control-heading" gap={3}>
      <Heading level={2} id="create-control-heading">New control definition</Heading>
      <form noValidate onSubmit={(event) => void submit(event)}>
        <VStack gap={4} maxWidth="42rem">
          <TextInput label="Title" value={title} onChange={setTitle} hasAutoFocus isRequired isDisabled={busy} />
          <TextArea label="Objective" value={objective} onChange={setObjective} rows={3} isRequired isDisabled={busy} />
          <TextArea label="Scope" value={scope} onChange={setScope} rows={3} isRequired isDisabled={busy} />
          <AssignmentMemberSelector
            access={access}
            role="operator"
            label="Control owner"
            value={ownerMemberId}
            onChange={setOwnerMemberId}
            onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
            isRequired
            isDisabled={busy}
          />
          <RadioList
            label="Applicability"
            value={applicability}
            onChange={(value) => { if (value === "applicable" || value === "excluded") setApplicability(value); }}
            isDisabled={busy}
          >
            <RadioListItem value="applicable" label="Applicable" />
            <RadioListItem value="excluded" label="Excluded" />
          </RadioList>
          <TextArea
            label="Applicability rationale"
            description="Required when the control is excluded."
            value={rationale}
            onChange={setRationale}
            rows={3}
            isRequired={applicability === "excluded"}
            isDisabled={busy}
          />
          <DateInput label="Next review date" presentation="native" value={reviewDate} onChange={setReviewDate} isRequired isDisabled={busy} />
          {error && <Text as="p" role="alert">{error}</Text>}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Save control" variant="primary" isLoading={busy} isDisabled={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
