import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import RiskScopePicker from "./RiskScopePicker";
import {
  normalizeRisk, riskLevels, treatmentStrategies, type Risk, type RiskDefinition, type RiskField, type RiskScopeSelection,
} from "./transport";

const levels = Object.entries(riskLevels).map(([value, label]) => ({ value, label }));
const strategies = Object.entries(treatmentStrategies).map(([value, label]) => ({ value, label }));

export default function RiskForm({
  access, initial, busy, conflict, error, onOwnerAccessError, onScopeAccessError, save, reload, cancel,
}: {
  access: WorkspaceAccess;
  initial?: Risk;
  busy: boolean;
  conflict: boolean;
  error: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  onScopeAccessError: (failure: unknown) => void;
  save: (definition: RiskDefinition) => void;
  reload: () => void;
  cancel: () => void;
}) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [riskStatement, setRiskStatement] = useState(initial?.riskStatement ?? "");
  const [ownerMemberId, setOwnerMemberId] = useState(initial?.ownerActive ? initial.ownerMemberId : "");
  const [owners, setOwners] = useState<ReadonlySet<string>>(() => new Set());
  const [scopeEntries, setScopeEntries] = useState<RiskScopeSelection[]>(initial?.scopeEntries ?? []);
  const [likelihood, setLikelihood] = useState<string | null>(initial?.likelihood ?? null);
  const [impact, setImpact] = useState<string | null>(initial?.impact ?? null);
  const [strategy, setStrategy] = useState<string | null>(initial?.treatment?.strategy ?? null);
  const [rationale, setRationale] = useState(initial?.treatment?.rationale ?? "");
  const [problem, setProblem] = useState<FieldProblem<RiskField> | null>(null);
  const serverError = useServerError(error, problem);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  const locked = busy || conflict;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (locked) return;
    const currentOwner = initial?.ownerActive && initial.ownerMemberId === ownerMemberId;
    const input = normalizeRisk({
      title, riskStatement, ownerMemberId: currentOwner || owners.has(ownerMemberId) ? ownerMemberId : "",
      scopeEntryIds: scopeEntries.map(({ id }) => id), likelihood, impact, strategy, rationale,
    });
    setProblem("error" in input ? input.error : null);
    if ("value" in input) {
      serverError.submitted();
      save(input.value);
    }
  }

  return (
    <VStack as="section" aria-labelledby="risk-form-heading" gap={3}>
      <Heading id="risk-form-heading" level={2} ref={heading} tabIndex={-1}>{initial ? "Reassess risk" : "Add risk"}</Heading>
      <form noValidate onSubmit={submit} onChange={serverError.edited}>
        <VStack gap={4} maxWidth="42rem">
          {initial && <Text as="p" color="secondary">Risk revision {initial.revision}</Text>}
          {conflict && (
            <Banner status="warning" role="alert" title="The risk revision changed."
              description={error || "Load the latest revision before reassessing this risk."}
              endContent={<Button type="button" label="Load latest revision" variant="secondary" isLoading={busy} onClick={reload} />} />
          )}
          <TextInput label="Title" value={title} onChange={setTitle} isRequired isDisabled={locked}
            status={fieldStatus(problem, "title")} />
          <TextArea label="Risk statement" value={riskStatement} onChange={setRiskStatement} rows={3} isRequired isDisabled={locked}
            status={fieldStatus(problem, "riskStatement")} />
          <AssignmentMemberSelector access={access} role="operator" label="Risk owner" value={ownerMemberId}
            onChange={setOwnerMemberId} onReturnedIdsChange={setOwners} onAuthFailure={onOwnerAccessError}
            isRequired isDisabled={locked} knownPeople={initial?.owner ? [initial.owner] : undefined}
            status={fieldStatus(problem, "owner")} />
          <RiskScopePicker access={access} selected={scopeEntries} onChange={setScopeEntries}
            onAccessError={onScopeAccessError} disabled={locked} />
          {problem?.field === "scope" && <FieldStatus type="error" variant="detached" message={problem.message} />}
          <VStack as="section" aria-labelledby="risk-assessment-heading" gap={3}>
            <Heading id="risk-assessment-heading" level={3}>Assessment</Heading>
            <Selector label="Likelihood" options={levels} value={likelihood} onChange={setLikelihood}
              hasClear isOptional isDisabled={locked} width="100%" status={fieldStatus(problem, "likelihood")} />
            <Selector label="Impact" options={levels} value={impact} onChange={setImpact}
              hasClear isOptional isDisabled={locked} width="100%" status={fieldStatus(problem, "impact")} />
          </VStack>
          <VStack as="section" aria-labelledby="risk-treatment-heading" gap={3}>
            <Heading id="risk-treatment-heading" level={3}>Treatment plan</Heading>
            <Selector label="Treatment strategy" options={strategies} value={strategy}
              onChange={(value) => { setStrategy(value); if (value === null) setRationale(""); }}
              hasClear isOptional isDisabled={locked} width="100%" />
            {strategy !== null && (
              <TextArea label="Treatment rationale" value={rationale} onChange={setRationale} rows={3} isRequired isDisabled={locked}
                status={fieldStatus(problem, "rationale")} />
            )}
          </VStack>
          {!conflict && serverError.shown && <Banner status="error" role="alert" title={serverError.shown} />}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label={initial ? "Save reassessment" : "Save risk"} isDisabled={locked} isLoading={busy && !conflict} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
