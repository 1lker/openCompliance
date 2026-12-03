import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { listOlderTreatmentControlRevisions, listTreatmentControlChoices } from "./treatmentControlTransport";

type OnAccessError = (failure: unknown) => void;
const plainText = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

function OlderControlRevisions({ access, control, selected, onSelect, onAccessError, disabled }: {
  access: WorkspaceAccess; control: Control; selected: Control;
  onSelect: (control: Control) => void; onAccessError: OnAccessError; disabled: boolean;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listOlderTreatmentControlRevisions(access, control, before, signal), [access, control]);
  const page = useScopeRecords(read, onAccessError);
  const cursor = page.page?.nextBefore ?? null;
  const choices = [control, ...(page.page?.items.map(({ snapshot }) => snapshot) ?? [])];

  return (
    <VStack id="older-treatment-control-revisions" gap={2}>
      {page.page && (
        <Selector label="Control revision" options={choices.map(({ revision }) => ({
          value: String(revision), label: `Revision ${revision}`,
        }))} value={String(selected.revision)} onChange={(value) => {
          const match = choices.find(({ revision }) => String(revision) === value);
          if (match) onSelect(match);
        }} isDisabled={disabled || page.status === "loading"} width="100%" />
      )}
      {page.page?.items.length === 0 && <Text as="p" color="secondary">No older control revisions found.</Text>}
      <ScopePageActions label="control revisions" status={page.status} hasOlder={cursor !== null}
        disabled={disabled} load={() => void page.load(cursor)} />
    </VStack>
  );
}

export default function TreatmentControlForm({ access, riskRevision, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess; riskRevision: number; busy: boolean; error: string;
  onAccessError: OnAccessError; save: (control: Control) => void; cancel: () => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listTreatmentControlChoices(access, before, signal), [access]);
  const controls = useScopeRecords(read, onAccessError);
  const [controlId, setControlId] = useState<string>();
  const [historical, setHistorical] = useState<Control>();
  const [showOlder, setShowOlder] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  const current = controls.page?.items.find(({ id }) => id === controlId);
  const selected = current && (historical ?? current);
  const cursor = controls.page?.nextBefore ?? null;
  const locked = busy || controls.status === "loading";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!locked && selected) save(selected);
  }

  return (
    <VStack as="section" aria-labelledby="add-treatment-control-heading" gap={3}>
      <Heading id="add-treatment-control-heading" level={4} ref={heading} tabIndex={-1}>Add treatment control</Heading>
      <form noValidate onSubmit={submit}>
        <VStack gap={3} maxWidth="42rem">
          <Text as="p" color="secondary">Risk revision {riskRevision}</Text>
          {!!controls.page?.items.length && (
            <Selector label="Control" options={controls.page.items.map(({ id, title }) => ({
              value: id, label: title, description: `Control ${id}`,
            }))} value={controlId} onChange={(value) => {
              setControlId(value);
              setHistorical(undefined);
              setShowOlder(false);
            }} isRequired isDisabled={locked} width="100%" />
          )}
          {controls.page?.items.length === 0 && <Text as="p" color="secondary">No controls available to link.</Text>}
          <ScopePageActions label="controls" status={controls.status} hasOlder={cursor !== null}
            disabled={busy} load={() => void controls.load(cursor)} />
          {current && current.revision > 1 && (
            <VStack hAlign="start">
              <Button type="button" label={showOlder ? "Hide older control revisions" : "View older control revisions"}
                variant="ghost" aria-expanded={showOlder} aria-controls={showOlder ? "older-treatment-control-revisions" : undefined}
                isDisabled={locked} onClick={() => setShowOlder((open) => !open)} />
            </VStack>
          )}
          {current && selected && showOlder && (
            <OlderControlRevisions key={current.id} access={access} control={current} selected={selected}
              onSelect={setHistorical} onAccessError={onAccessError} disabled={locked} />
          )}
          {selected && (
            <VStack as="section" aria-label="Control preview" gap={2}>
              <Heading level={5} id="treatment-control-title">{selected.title}</Heading>
              <Text as="p" id="treatment-control-revision" type="supporting">Control {selected.id} · Control revision {selected.revision}</Text>
              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Objective"><Text style={plainText}>{selected.objective}</Text></MetadataListItem>
                <MetadataListItem label="Scope"><Text style={plainText}>{selected.scope}</Text></MetadataListItem>
              </MetadataList>
            </VStack>
          )}
          {error && <Text as="p" role="alert">{error}</Text>}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Link treatment control" isDisabled={locked || !selected} isLoading={busy}
              aria-describedby={selected ? "treatment-control-title treatment-control-revision" : undefined} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
