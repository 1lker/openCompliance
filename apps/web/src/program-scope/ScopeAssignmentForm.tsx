import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { useControlSubsectionLevel } from "../controls/outline";
import { Actions, ContentStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { ScopeEntryPicker, type ScopeSelectionItem } from "./ScopeEntryPicker";
import type { ScopeEntry } from "./transport";

function toScopeEntry(item: ScopeSelectionItem | undefined): ScopeEntry | undefined {
  if (!item || item.description === undefined || item.createdAt === undefined || item.createdByMemberId === undefined) {
    return undefined;
  }
  return {
    id: item.id,
    kind: item.kind,
    name: item.name,
    description: item.description,
    createdAt: item.createdAt,
    createdByMemberId: item.createdByMemberId,
  };
}

export default function ScopeAssignmentForm({ access, revision, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess;
  revision: number;
  busy: boolean;
  error: string;
  onAccessError: (failure: unknown) => void;
  save: (entry: ScopeEntry) => void;
  cancel: () => void;
}) {
  const [selection, setSelection] = useState<ScopeSelectionItem[]>([]);
  const heading = useRef<HTMLHeadingElement>(null);
  const level = useControlSubsectionLevel();
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  const selected = toScopeEntry(selection[0]);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!busy && selected) save(selected);
  }

  return (
    <ContentStack as="section" aria-labelledby="assign-scope-entry-heading">
      <Heading level={3} accessibilityLevel={level} id="assign-scope-entry-heading" ref={heading} tabIndex={-1}>Assign scope entry</Heading>
      <form noValidate onSubmit={submit}>
        <FormLayout>
          <Text as="p" color="secondary">Control revision {revision}</Text>
          <ScopeEntryPicker
            access={access}
            mode="register"
            selected={selection}
            onChange={setSelection}
            limit={1}
            trayPlacement="inline"
            disabled={busy}
            emptyText="No scope entries yet. Add an entry in Program scope."
            onAccessError={onAccessError}
          />
          {selected && (
            <WrittenText as="p" id="selected-scope-description">
              {selected.description}
            </WrittenText>
          )}
          {error && <Banner status="error" role="alert" title={error} />}
          <Actions>
            <Button type="submit" label="Save scope assignment" isDisabled={busy || !selected} isLoading={busy}
              aria-describedby={selected ? "selected-scope-description" : undefined} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </Actions>
        </FormLayout>
      </form>
    </ContentStack>
  );
}
