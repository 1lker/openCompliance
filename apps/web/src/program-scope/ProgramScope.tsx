import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { WorkspacePending } from "../WorkspaceFeedback";
import ScopeEntryForm from "./ScopeEntryForm";
import { ScopePageActions, ScopeRecordTime } from "./ScopeRecords";
import { createScopeEntry, listScopeEntries, scopeKinds, type ScopeDefinition } from "./transport";
import { bounded, useScopeRecords } from "./useScopeRecords";

export default function ProgramScope({ access, onAccessChange }: {
  access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal), [access]);
  const accessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const records = useScopeRecords(read, accessFailure);
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const busyRef = useRef(false);
  const requests = useRef(new Map<string, string>());
  const addButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);

  useLayoutEffect(() => {
    if (hadForm.current && !formOpen) addButton.current?.focus();
    hadForm.current = formOpen;
  }, [formOpen]);

  async function save(input: ScopeDefinition) {
    const signal = records.mutationSignal();
    if (!signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError("");
    const key = JSON.stringify(input);
    let requestId = requests.current.get(key);
    if (!requestId) {
      requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
      requests.current.set(key, requestId);
    }
    try {
      const entry = await createScopeEntry(access, input, requestId, bounded(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      records.remember(entry);
      setFormOpen(false);
      setSaved(true);
    } catch (failure) {
      if (signal.aborted || records.rejectScope(failure)) return;
      if (failure instanceof ControlApiError && failure.status === 409 && failure.code === "request_id_reused") {
        requests.current.delete(key);
        setError("This request conflicts with an existing scope entry. Try saving again.");
      } else {
        setError("Could not save the scope entry. Try again.");
      }
    } finally {
      if (!signal.aborted) {
        busyRef.current = false;
        setBusy(false);
      }
    }
  }

  if (records.status === "unavailable") {
    return <EmptyState title="Program scope unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!records.page && records.status === "loading") return <WorkspacePending view="program-scope" />;
  const cursor = records.page?.nextBefore ?? null;

  return (
    <VStack gap={4} style={{ overflowWrap: "anywhere" }}>
      {records.page && !formOpen && (
        <VStack hAlign="start">
          <Button ref={addButton} label="Add scope entry" isDisabled={records.status === "loading"}
            onClick={() => { setError(""); setSaved(false); setFormOpen(true); }} />
        </VStack>
      )}
      {formOpen && <ScopeEntryForm busy={busy} error={error} save={(value) => void save(value)} cancel={() => setFormOpen(false)} />}
      {saved && <Text as="p" role="status">Scope entry saved.</Text>}
      {records.page?.items.length ? (
        <List aria-label="Scope entries" hasDividers>
          {records.page.items.map((entry) => (
            <ListItem key={entry.id} label={<Text weight="semibold">{entry.name}</Text>} description={(
              <VStack gap={1}>
                <Text type="supporting">{scopeKinds[entry.kind]}</Text>
                <Text as="p">{entry.description}</Text>
                <ScopeRecordTime member={entry.createdByMemberId} timestamp={entry.createdAt} label="Recorded by" />
              </VStack>
            )} />
          ))}
        </List>
      ) : records.page && !formOpen && <EmptyState title="No scope entries yet" headingLevel={2} />}
      <ScopePageActions label="scope entries" status={records.status} hasOlder={cursor !== null}
        disabled={formOpen} load={() => void records.load(cursor)} />
    </VStack>
  );
}
