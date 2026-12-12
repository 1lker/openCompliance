import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ContentStack, Facts } from "../ui/layout";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import { WrittenText } from "../ui/WrittenText";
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
  const previewId = useId();
  const olderId = useId();
  const selected = current && (historical ?? current);
  const viewingOlder = Boolean(current && selected && selected.revision < current.revision);

  return (
    <ContentStack>
      <ControlPicker
        access={access}
        label="Control"
        value={current ?? null}
        onChange={(control) => {
          setCurrent(control ?? undefined);
          setHistorical(undefined);
        }}
        isRequired
        isDisabled={disabled}
        onAccessError={onAccessError}
      />
      {current && selected && current.revision > 1 && (
        <OlderControlRevisions
          key={`${current.id}:${current.revision}`}
          id={olderId}
          access={access}
          control={current}
          selected={selected}
          onSelect={(choice) => setHistorical(choice.revision === current.revision ? undefined : choice)}
          onAccessError={onAccessError}
          disabled={disabled}
        />
      )}
      {selected && (
        <ContentStack as="section" id={previewId} aria-label="Control preview">
          {viewingOlder && (
            <Text type="supporting" color="secondary">
              {selected.title !== current?.title
                ? `${selected.title} · Revision ${selected.revision} of ${current?.revision}`
                : `Earlier revision (Revision ${selected.revision} of ${current?.revision})`}
            </Text>
          )}
          <Facts placement="stack">
            <MetadataListItem label="Objective"><WrittenText>{selected.objective}</WrittenText></MetadataListItem>
            <MetadataListItem label="Scope"><WrittenText>{selected.scope}</WrittenText></MetadataListItem>
          </Facts>
        </ContentStack>
      )}
      {actions(selected, disabled, selected ? previewId : undefined)}
    </ContentStack>
  );
}
