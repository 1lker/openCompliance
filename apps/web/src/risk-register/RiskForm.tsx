import { Button } from "@astryxdesign/core/Button";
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
import type { ScopeEntry } from "../program-scope/transport";
import RiskScopePicker from "./RiskScopePicker";
import { normalizeRisk, riskLevels, treatmentStrategies, type RiskDefinition } from "./transport";

const levels = Object.entries(riskLevels).map(([value, label]) => ({ value, label }));
const strategies = Object.entries(treatmentStrategies).map(([value, label]) => ({ value, label }));

export default function RiskForm({
  access, busy, error, onOwnerAccessError, onScopeAccessError, save, cancel,
}: {
  access: WorkspaceAccess;
  busy: boolean;
  error: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  onScopeAccessError: (failure: unknown) => void;
  save: (definition: RiskDefinition) => void;
  cancel: () => void;
}) {
  const [title, setTitle] = useState("");
  const [riskStatement, setRiskStatement] = useState("");
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [owners, setOwners] = useState<ReadonlySet<string>>(() => new Set());
  const [scopeEntries, setScopeEntries] = useState<ScopeEntry[]>([]);
  const [likelihood, setLikelihood] = useState<string | null>(null);
  const [impact, setImpact] = useState<string | null>(null);
  const [strategy, setStrategy] = useState<string | null>(null);
  const [rationale, setRationale] = useState("");
  const [validation, setValidation] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const input = normalizeRisk({
      title, riskStatement, ownerMemberId: owners.has(ownerMemberId) ? ownerMemberId : "",
      scopeEntryIds: scopeEntries.map(({ id }) => id), likelihood, impact, strategy, rationale,
    });
    setValidation("error" in input ? input.error : "");
    if ("value" in input) save(input.value);
  }

  return (
    <VStack as="section" aria-labelledby="add-risk-heading" gap={3}>
      <Heading id="add-risk-heading" level={2} ref={heading} tabIndex={-1}>Add risk</Heading>
      <form noValidate onSubmit={submit}>
        <VStack gap={4} maxWidth="42rem">
          <TextInput label="Title" value={title} onChange={setTitle} isRequired isDisabled={busy} />
          <TextArea label="Risk statement" value={riskStatement} onChange={setRiskStatement} rows={3} isRequired isDisabled={busy} />
          <AssignmentMemberSelector access={access} role="operator" label="Risk owner" value={ownerMemberId}
            onChange={setOwnerMemberId} onReturnedIdsChange={setOwners} onAuthFailure={onOwnerAccessError}
            isRequired isDisabled={busy} />
          <RiskScopePicker access={access} selected={scopeEntries} onChange={setScopeEntries}
            onAccessError={onScopeAccessError} disabled={busy} />
          <VStack as="section" aria-labelledby="risk-assessment-heading" gap={3}>
            <Heading id="risk-assessment-heading" level={3}>Assessment</Heading>
            <Selector label="Likelihood" options={levels} value={likelihood} onChange={setLikelihood}
              hasClear isOptional isDisabled={busy} width="100%" />
            <Selector label="Impact" options={levels} value={impact} onChange={setImpact}
              hasClear isOptional isDisabled={busy} width="100%" />
          </VStack>
          <VStack as="section" aria-labelledby="risk-treatment-heading" gap={3}>
            <Heading id="risk-treatment-heading" level={3}>Treatment plan</Heading>
            <Selector label="Treatment strategy" options={strategies} value={strategy}
              onChange={(value) => { setStrategy(value); if (value === null) setRationale(""); }}
              hasClear isOptional isDisabled={busy} width="100%" />
            {strategy !== null && (
              <TextArea label="Treatment rationale" value={rationale} onChange={setRationale} rows={3} isRequired isDisabled={busy} />
            )}
          </VStack>
          {(validation || error) && <Text as="p" role="alert">{validation || error}</Text>}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Save risk" isDisabled={busy} isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
