import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useControlSectionLevel } from "../controls/outline";
import type { Control } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, Region, Rows, TightStack } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import ScopeAssignmentForm from "./ScopeAssignmentForm";
import { ScopePageActions, ScopeRecordTime } from "./ScopeRecords";
import { assignScopeEntry, listScopeAssignments, scopeKinds, type ScopeEntry } from "./transport";
import { useScopeRecords } from "./useScopeRecords";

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
  const formVisible = !needsReload && formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useLayoutEffect(() => {
    const wasOpen = hadForm.current;
    hadForm.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : assignButton.current));
    }
  }, [formVisible]);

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
      if (!reload && failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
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
      const result = await assignScopeEntry(access, id, revision, entry, withRequestTimeout(signal));
      if (signal.aborted) return;
      records.remember(result.link);
      setFormOpen(false);
      toast.done(result.status === 200 ? "Scope entry already assigned." : "Scope entry assigned.");
    });
  }

  return (
    <Region
      title="Scope assignments"
      level={sectionLevel}
      headingId="scope-assignments-heading"
      actions={!needsReload && records.page && meets(access, MANAGE_CONTROL_REQUIRES) ? (
        <Button
          ref={assignButton}
          label="Assign scope entry"
          variant="secondary"
          isDisabled={records.status === "loading" || formOpen}
          onClick={() => { setError(""); setFormOpen(true); }}
        />
      ) : undefined}
    >
      {needsReload && (
        <Banner status="warning" role="alert" title="The control revision changed."
          description={error || "Reload the current revision, then choose the scope entry again."}
          endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary" isLoading={busy}
            isDisabled={records.status === "loading"} onClick={() => void act(onReloadControl, true)} />} />
      )}
      <OverlayPresence value={formVisible}>
        <ScopeAssignmentForm access={access} revision={revision} busy={busy} error={error} onAccessError={onAccessError}
          save={save} cancel={() => setFormOpen(false)} />
      </OverlayPresence>
      {records.page?.items.length ? (
        <Rows aria-label="Control scope assignments">
          {records.page.items.map((link) => (
            <ListItem key={link.id} label={<Text weight="semibold">{link.scopeEntry.name}</Text>} description={(
              <TightStack>
                <InlineFacts items={[scopeKinds[link.scopeEntry.kind], `Control revision ${link.controlRevision}`]} />
                <Text as="p">{link.scopeEntry.description}</Text>
                <ScopeRecordTime member={link.linkedBy} timestamp={link.linkedAt} label="Assigned by" />
              </TightStack>
            )} />
          ))}
        </Rows>
      ) : records.page && <Text as="p" color="secondary">No scope assignments recorded.</Text>}
      <ScopePageActions label="scope assignments" status={records.status} hasOlder={cursor !== null}
        disabled={busy || formOpen} load={() => void records.load(cursor)} />
    </Region>
  );
}
