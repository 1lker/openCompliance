import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError, type Control } from "../controls/transport";
import ScopeAssignmentForm from "./ScopeAssignmentForm";
import { ScopePageActions, ScopeRecordTime } from "./ScopeRecords";
import { assignScopeEntry, listScopeAssignments, scopeKinds, type ScopeEntry } from "./transport";
import { bounded, useScopeRecords } from "./useScopeRecords";
import { useActionToast } from "../ui/feedback";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { useControlSectionLevel } from "../controls/outline";

export default function ControlScopeAssignments({
  access, control, needsReload, onAccessError, onStaleControl, onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => void;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const sectionLevel = useControlSectionLevel();
  const { id, revision } = control;
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeAssignments(access, id, before, signal), [access, id]);
  const records = useScopeRecords(read, onAccessError);
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [error, setError] = useState("");
  const pending = useRef(false);
  const assignButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const cursor = records.page?.nextBefore ?? null;

  useLayoutEffect(() => {
    if (hadForm.current && !formOpen) (needsReload ? reloadButton : assignButton).current?.focus();
    hadForm.current = formOpen;
  }, [needsReload, formOpen]);

  async function act(run: (signal: AbortSignal) => Promise<unknown>, reload = false) {
    const signal = records.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (signal.aborted || records.rejectScope(failure)) return;
      if (!reload && failure instanceof ControlApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleControl();
        setFormOpen(false);
      } else {
        setError(reload ? "Could not load the current control revision." : "Could not save the scope assignment. Try again.");
      }
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function save(entry: ScopeEntry) {
    if (needsReload || !formOpen || !records.page) return;
    void act(async (signal) => {
      const result = await assignScopeEntry(access, id, revision, entry, bounded(signal));
      if (signal.aborted) return;
      records.remember(result.link);
      setFormOpen(false);
      toast.done(result.status === 200 ? "Scope entry already assigned." : "Scope entry assigned.");
    });
  }

  return (
    <VStack as="section" id="control-scope-assignments" aria-labelledby="scope-assignments-heading" gap={3}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="scope-assignments-heading" level={sectionLevel}>Scope assignments</Heading>
        {!needsReload && records.page && !formOpen && meets(access, MANAGE_CONTROL_REQUIRES) && (
          <Button ref={assignButton} label="Assign scope entry" isDisabled={records.status === "loading"}
            onClick={() => { setError(""); setFormOpen(true); }} />
        )}
      </HStack>
      {needsReload && (
        <Banner status="warning" role="alert" title="The control revision changed."
          description={error || "Reload the current revision, then choose the scope entry again."}
          endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary" isLoading={busy}
            isDisabled={records.status === "loading"} onClick={() => void act(onReloadControl, true)} />} />
      )}
      {!needsReload && formOpen && (
        <ScopeAssignmentForm access={access} revision={revision} busy={busy} error={error} onAccessError={onAccessError}
          save={save} cancel={() => setFormOpen(false)} />
      )}
      {records.page?.items.length ? (
        <List hasDividers aria-label="Control scope assignments">
          {records.page.items.map((link) => (
            <ListItem key={link.id} label={<Text weight="semibold">{link.scopeEntry.name}</Text>} description={(
              <VStack gap={1}>
                <Text type="supporting">{scopeKinds[link.scopeEntry.kind]} · Control revision {link.controlRevision}</Text>
                <Text as="p">{link.scopeEntry.description}</Text>
                <ScopeRecordTime member={link.linkedBy} timestamp={link.linkedAt} label="Assigned by" />
              </VStack>
            )} />
          ))}
        </List>
      ) : records.page && <Text as="p" color="secondary">No scope assignments recorded.</Text>}
      <ScopePageActions label="scope assignments" status={records.status} hasOlder={cursor !== null}
        disabled={busy || formOpen} load={() => void records.load(cursor)} />
    </VStack>
  );
}
