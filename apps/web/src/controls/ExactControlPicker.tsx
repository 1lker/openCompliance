import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { listControlChoices } from "./controlChoices";
import OlderControlRevisions from "./OlderControlRevisions";
import type { Control } from "./transport";

const plainText = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

export default function ExactControlPicker({ access, disabled, onAccessError, actions }: {
  access: WorkspaceAccess;
  disabled: boolean;
  onAccessError: (failure: unknown) => void;
  actions: (selection: Control | undefined, locked: boolean, describedBy?: string) => ReactNode;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) => listControlChoices(access, before, signal), [access]);
  const controls = useScopeRecords(read, onAccessError);
  const [controlId, setControlId] = useState<string>();
  const [historical, setHistorical] = useState<Control>();
  const [showOlder, setShowOlder] = useState(false);
  const titleId = useId();
  const revisionId = useId();
  const olderId = useId();
  const current = controls.page?.items.find(({ id }) => id === controlId);
  const selected = current && (historical ?? current);
  const cursor = controls.page?.nextBefore ?? null;
  const locked = disabled || controls.status === "loading";

  return (
    <VStack gap={3}>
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
        disabled={disabled} load={() => void controls.load(cursor)} />
      {current && current.revision > 1 && (
        <VStack hAlign="start">
          <Button type="button" label={showOlder ? "Hide older control revisions" : "View older control revisions"}
            variant="ghost" aria-expanded={showOlder} aria-controls={showOlder ? olderId : undefined}
            isDisabled={locked} onClick={() => setShowOlder((open) => !open)} />
        </VStack>
      )}
      {current && selected && showOlder && (
        <OlderControlRevisions key={current.id} id={olderId} access={access} control={current} selected={selected}
          onSelect={setHistorical} onAccessError={onAccessError} disabled={locked} />
      )}
      {selected && (
        <VStack as="section" aria-label="Control preview" gap={2}>
          <Heading level={5} id={titleId}>{selected.title}</Heading>
          <Text as="p" id={revisionId} type="supporting">Control {selected.id} · Control revision {selected.revision}</Text>
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Objective"><Text style={plainText}>{selected.objective}</Text></MetadataListItem>
            <MetadataListItem label="Scope"><Text style={plainText}>{selected.scope}</Text></MetadataListItem>
          </MetadataList>
        </VStack>
      )}
      {actions(selected, locked, selected ? `${titleId} ${revisionId}` : undefined)}
    </VStack>
  );
}
