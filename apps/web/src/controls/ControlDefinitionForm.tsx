import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { isValidMemberId } from "../assignment-members/transport";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { versionLabel } from "../test-catalog/display";
import { readCatalog } from "../test-catalog/transport";
import { categoryOptions, isEvidenceCategory, type EvidenceCategory } from "./evidenceCategory";
import { ControlApiError, isControlDate, type Control, type ControlDefinition, type ControlWriteResult } from "./transport";

function validText(value: string, limit: number) {
  return !value.includes("\0") && [...value].length <= limit;
}

function createFailure(failure: unknown, rule: string | null) {
  if (failure instanceof ControlApiError) {
    if (failure.status === 404) return "The selected owner is unavailable. Choose an active operator.";
    if (failure.code === "automated_rule_unknown") return `This release does not run ${rule ?? "that test"}. Choose one of the listed tests.`;
    if (failure.code === "automated_rule_required") return "Choose the automated test that checks this control.";
    if (failure.code === "exclusion_rationale_required") return "Enter a rationale for excluding this control.";
    if (failure.code === "request_id_reused") return "This request conflicts with an existing control. Edit the definition or cancel.";
    if (failure.status === 400) return "Review the control definition and try again.";
  }
  return "Could not save this control. Try again.";
}

/** The tests this release describes, every version, for an automated control to name. */
function AutomatedRuleField({ access, value, onChange, onAccessChange, isDisabled }: {
  access: WorkspaceAccess;
  value: string | null;
  onChange: (rule: string | null) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled: boolean;
}) {
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const options = (catalog.data?.value.entries ?? []).flatMap((entry) => entry.versions.map((version) => ({
    value: version.version,
    label: `${entry.title} · ${versionLabel(version.version)}`,
  })));
  if (catalog.status === "error" && !catalog.data) {
    return (
      <Text as="p" role="alert">
        Could not load the tests this release runs.{" "}
        <Button type="button" label="Retry" variant="ghost" onClick={() => void catalog.load()} />
      </Text>
    );
  }
  return (
    <Selector
      label="Automated test"
      description="The test that checks this control, with its version."
      options={options}
      value={options.some((option) => option.value === value) ? value : null}
      placeholder={catalog.data ? "Choose a test" : "Loading tests"}
      hasClear
      isOptional
      isDisabled={isDisabled || !catalog.data}
      onChange={onChange}
    />
  );
}

export default function ControlDefinitionForm({
  access,
  initial,
  onAccessChange,
  save,
  onLoadLatest,
  onSaved,
  onCancel,
}: {
  access: WorkspaceAccess;
  initial?: Control;
  onAccessChange: (error?: ApiError) => void;
  save: (definition: ControlDefinition, requestId: string, signal: AbortSignal) => Promise<ControlWriteResult | undefined>;
  onLoadLatest?: (signal: AbortSignal) => Promise<void>;
  onSaved: (result: ControlWriteResult) => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [objective, setObjective] = useState(initial?.objective ?? "");
  const [scope, setScope] = useState(initial?.scope ?? "");
  const [ownerMemberId, setOwnerMemberId] = useState(initial?.ownerActive ? initial.ownerMemberId : "");
  const [applicability, setApplicability] = useState<ControlDefinition["applicability"]>(initial?.applicability ?? "applicable");
  const [rationale, setRationale] = useState(initial?.applicabilityRationale ?? "");
  const [reviewDate, setReviewDate] = useState(initial?.nextReviewOn as ISODateString | undefined);
  const [category, setCategory] = useState<EvidenceCategory | null>(initial?.evidenceCategory ?? null);
  const [rule, setRule] = useState<string | null>(initial?.automatedRule ?? null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [conflict, setConflict] = useState(false);
  const pending = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const prior = useRef<{ key: string; id: string } | undefined>(undefined);
  const locked = busy || conflict;

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pending.current || conflict) return;
    const definition = {
      title: title.trim(),
      objective: objective.trim(),
      scope: scope.trim(),
      ownerMemberId,
      applicability,
      applicabilityRationale: rationale.trim() || null,
      nextReviewOn: reviewDate ?? "",
      evidenceCategory: category ?? undefined,
      automatedRule: category === "automated_rule" ? rule ?? undefined : undefined,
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
    if (category === "automated_rule" && !rule) {
      setError("Choose the automated test that checks this control.");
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
      const result = await save(definition, prior.current.id, signal);
      if (!signal.aborted && result) onSaved(result);
    } catch (failure) {
      if (signal.aborted) return;
      if (initial && failure instanceof ControlApiError && failure.status === 409 && failure.code === "revision_changed") {
        setConflict(true);
      } else {
        setError(createFailure(failure, rule));
      }
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  async function loadLatest() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || !onLoadLatest || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await onLoadLatest(signal);
    } catch {
      if (!signal.aborted) setError("Could not load the latest revision. Try again.");
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return (
    <VStack as="section" aria-labelledby="control-form-heading" gap={3}>
      <Heading level={2} id="control-form-heading">{initial ? "Edit control definition" : "New control definition"}</Heading>
      <form noValidate onSubmit={(event) => void submit(event)}>
        <VStack gap={4} maxWidth="42rem">
          <TextInput label="Title" value={title} onChange={setTitle} hasAutoFocus isRequired isDisabled={locked} />
          <TextArea label="Objective" value={objective} onChange={setObjective} rows={3} isRequired isDisabled={locked} />
          <TextArea label="Scope" value={scope} onChange={setScope} rows={3} isRequired isDisabled={locked} />
          <AssignmentMemberSelector
            access={access}
            role="operator"
            label="Control owner"
            value={ownerMemberId}
            onChange={setOwnerMemberId}
            onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
            isRequired
            isDisabled={locked}
          />
          <RadioList
            label="Applicability"
            value={applicability}
            onChange={(value) => { if (value === "applicable" || value === "excluded") setApplicability(value); }}
            isDisabled={locked}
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
            isDisabled={locked}
          />
          <DateInput label="Next review date" presentation="native" value={reviewDate} onChange={setReviewDate} isRequired isDisabled={locked} />
          <Selector
            label="Evidence category"
            description="How this control is evidenced."
            options={categoryOptions}
            value={category}
            placeholder="No category"
            hasClear
            isOptional
            isDisabled={locked}
            onChange={(value) => {
              const next = isEvidenceCategory(value) ? value : null;
              setCategory(next);
              if (next !== "automated_rule") setRule(null);
            }}
          />
          {category === "automated_rule" && (
            <AutomatedRuleField access={access} value={rule} onChange={setRule} onAccessChange={onAccessChange} isDisabled={locked} />
          )}
          {conflict && (
            <Text as="p" role="alert">
              This control has a newer revision. Load the latest revision to replace this draft before editing again.
            </Text>
          )}
          {error && <Text as="p" role="alert">{error}</Text>}
          <HStack gap={2} wrap="wrap">
            {conflict ? (
              <Button type="button" label="Load latest revision" variant="primary" isLoading={busy} onClick={() => void loadLatest()} />
            ) : (
              <Button type="submit" label={initial ? "Save revision" : "Save control"} variant="primary" isLoading={busy} isDisabled={busy} />
            )}
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
