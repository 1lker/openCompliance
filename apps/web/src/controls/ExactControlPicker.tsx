import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ContentStack, Facts, InlineFacts } from "../ui/layout";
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
  const { t } = useTranslation("controls-frameworks");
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
        label={t("control")}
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
        <ContentStack as="section" id={previewId} aria-label={t("controlPreview")}>
          {viewingOlder && (
            <InlineFacts
              items={selected.title !== current?.title
                ? [selected.title, t("revision1Of2", { value: selected.revision, second: current?.revision })]
                : [t("earlierRevisionRevision1Of2", { value: selected.revision, second: current?.revision })]}
            />
          )}
          <Facts placement="stack">
            <MetadataListItem label={t("objective")}><WrittenText>{selected.objective}</WrittenText></MetadataListItem>
            <MetadataListItem label={t("scope")}><WrittenText>{selected.scope}</WrittenText></MetadataListItem>
          </Facts>
        </ContentStack>
      )}
      {actions(selected, disabled, selected ? previewId : undefined)}
    </ContentStack>
  );
}
