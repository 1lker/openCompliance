import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions } from "./ScopeRecords";
import { listScopeEntries, scopeKinds, type ScopeEntry } from "./transport";
import { useScopeRecords } from "./useScopeRecords";
import { useControlSubsectionLevel } from "../controls/outline";

export default function ScopeAssignmentForm({ access, revision, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess;
  revision: number;
  busy: boolean;
  error: string;
  onAccessError: (failure: unknown) => void;
  save: (entry: ScopeEntry) => void;
  cancel: () => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal), [access]);
  const records = useScopeRecords(read, onAccessError);
  const [selection, setSelection] = useState<string>();
  const heading = useRef<HTMLHeadingElement>(null);
  const level = useControlSubsectionLevel();
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  const cursor = records.page?.nextBefore ?? null;
  const selected = records.page?.items.find(({ id }) => id === selection);
  const locked = busy || records.status === "loading";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!locked && selected) save(selected);
  }

  return (
    <VStack as="section" aria-labelledby="assign-scope-entry-heading" gap={3}>
      <Heading level={level} id="assign-scope-entry-heading" ref={heading} tabIndex={-1}>Assign scope entry</Heading>
      <form noValidate onSubmit={submit}>
        <VStack gap={3} maxWidth="42rem">
          <Text as="p" color="secondary">Control revision {revision}</Text>
          {!!records.page?.items.length && (
            <Selector label="Scope entry" value={selection} onChange={setSelection} isRequired isDisabled={locked}
              width="100%" options={records.page.items.map((entry) => ({
                value: entry.id, label: entry.name, description: `${scopeKinds[entry.kind]} · ${entry.id}`,
              }))} />
          )}
          {records.page?.items.length === 0 && <Text as="p" color="secondary">No scope entries yet. Add an entry in Program scope.</Text>}
          <ScopePageActions label="scope entries" status={records.status} hasOlder={cursor !== null}
            disabled={busy} load={() => void records.load(cursor)} />
          {selected && (
            <Text as="p" id="selected-scope-description" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {selected.description}
            </Text>
          )}
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Save scope assignment" isDisabled={locked || !selected} isLoading={busy}
              aria-describedby={selected ? "selected-scope-description" : undefined} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
