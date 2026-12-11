import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { Actions, ContentStack, Facts, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import ControlSearchPicker from "./ControlSearchPicker";
import OlderControlRevisions from "./OlderControlRevisions";
import type { Control } from "./transport";

export default function ExactControlPicker({ access, disabled, onAccessError, actions }: {
  access: WorkspaceAccess;
  disabled: boolean;
  onAccessError: (failure: unknown) => void;
  actions: (selection: Control | undefined, locked: boolean, describedBy?: string) => ReactNode;
}) {
  const [current, setCurrent] = useState<Control>();
  const [historical, setHistorical] = useState<Control>();
  const [showOlder, setShowOlder] = useState(false);
  const titleId = useId();
  const revisionId = useId();
  const olderId = useId();
  const selected = current && (historical ?? current);

  return (
    <ContentStack>
      <ControlSearchPicker access={access} label="Control" value={current ?? null} onChange={(control) => {
        setCurrent(control ?? undefined);
        setHistorical(undefined);
        setShowOlder(false);
      }} isRequired isDisabled={disabled} onAccessError={onAccessError} />
      {current && current.revision > 1 && (
        <Actions>
          <Button type="button" label={showOlder ? "Hide older control revisions" : "View older control revisions"}
            variant="ghost" aria-expanded={showOlder} aria-controls={showOlder ? olderId : undefined}
            isDisabled={disabled} onClick={() => setShowOlder((open) => !open)} />
        </Actions>
      )}
      {current && selected && showOlder && (
        <OlderControlRevisions key={current.id} id={olderId} access={access} control={current} selected={selected}
          onSelect={setHistorical} onAccessError={onAccessError} disabled={disabled} />
      )}
      {selected && (
        <ContentStack as="section" aria-label="Control preview">
          <TightStack>
            <Text type="label" id={titleId}>{selected.title}</Text>
            <Text as="p" id={revisionId} type="supporting">Control {selected.id} · Control revision {selected.revision}</Text>
          </TightStack>
          <Facts placement="stack">
            <MetadataListItem label="Objective"><WrittenText>{selected.objective}</WrittenText></MetadataListItem>
            <MetadataListItem label="Scope"><WrittenText>{selected.scope}</WrittenText></MetadataListItem>
          </Facts>
        </ContentStack>
      )}
      {actions(selected, disabled, selected ? `${titleId} ${revisionId}` : undefined)}
    </ContentStack>
  );
}
