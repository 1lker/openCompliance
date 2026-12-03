import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { listScopeEntries, scopeKinds } from "../program-scope/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import type { RiskScopeSelection } from "./transport";

type PickerProps = {
  access: WorkspaceAccess;
  selected: RiskScopeSelection[];
  onChange: (selected: RiskScopeSelection[]) => void;
  onAccessError: (failure: unknown) => void;
  disabled: boolean;
};

const descriptionStyle = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

function ScopeChoices({ access, selected, onChange, onAccessError, disabled }: PickerProps) {
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal), [access]);
  const records = useScopeRecords(read, onAccessError);
  const [candidateId, setCandidateId] = useState<string>();
  const cursor = records.page?.nextBefore ?? null;
  const available = records.page?.items.filter(({ id }) => !selected.some((entry) => entry.id === id)) ?? [];
  const candidate = available.find(({ id }) => id === candidateId);
  const locked = disabled || records.status === "loading" || selected.length >= 30;

  return (
    <VStack id="risk-scope-choices" gap={2}>
      {records.page && !available.length && <Text as="p" color="secondary">No scope entries to add on this page.</Text>}
      {available.length > 0 && (
        <Selector label="Scope entry" options={available.map((entry) => ({
          value: entry.id, label: entry.name, description: `${scopeKinds[entry.kind]} · ${entry.id}`,
        }))} value={candidateId} onChange={setCandidateId} isDisabled={locked} width="100%" />
      )}
      {candidate && (
        <VStack hAlign="start" gap={2}>
          <Text as="p" id="risk-scope-preview" style={descriptionStyle}>{candidate.description}</Text>
          <Button label="Add scope entry to risk" variant="secondary" aria-describedby="risk-scope-preview" isDisabled={locked}
            onClick={() => { onChange([...selected, candidate]); setCandidateId(undefined); }} />
        </VStack>
      )}
      <ScopePageActions label="scope entries" status={records.status} hasOlder={cursor !== null}
        disabled={disabled} load={() => void records.load(cursor)} />
    </VStack>
  );
}

export default function RiskScopePicker(props: PickerProps) {
  const [open, setOpen] = useState(false);
  const { selected, onChange, disabled } = props;

  return (
    <VStack as="section" aria-labelledby="risk-scope-heading" gap={2}>
      <Heading id="risk-scope-heading" level={3}>Scope entries</Heading>
      {selected.length > 0 && (
        <List aria-label="Selected scope entries" hasDividers>
          {selected.map((entry) => (
            <ListItem key={entry.id} label={<Text weight="semibold">{entry.name}</Text>} description={(
              <VStack gap={1} hAlign="start">
                <Text type="supporting">{scopeKinds[entry.kind]} · {entry.id}</Text>
                {entry.description && <Text as="p" style={descriptionStyle}>{entry.description}</Text>}
                <Button label={`Remove ${entry.name} (${entry.id})`} variant="ghost" isDisabled={disabled}
                  onClick={() => onChange(selected.filter(({ id }) => id !== entry.id))} />
              </VStack>
            )} />
          ))}
        </List>
      )}
      {selected.length === 30 && <Text as="p" color="secondary">30 scope entries selected.</Text>}
      <VStack hAlign="start">
        <Button label={open ? "Hide scope choices" : "Choose scope entries"} variant="secondary"
          aria-expanded={open} aria-controls={open ? "risk-scope-choices" : undefined}
          isDisabled={disabled} onClick={() => setOpen((current) => !current)} />
      </VStack>
      {open && <ScopeChoices {...props} />}
    </VStack>
  );
}
