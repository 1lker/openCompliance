import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { bounded, useScopeRecords } from "../program-scope/useScopeRecords";
import { WorkspacePending } from "../WorkspaceFeedback";
import StatementDetail from "./StatementDetail";
import StatementForm from "./StatementForm";
import { createStatement, listStatements, type Statement, type StatementInput } from "./transport";
import { useActionToast } from "../ui/feedback";
import { PageHeaderActions } from "../ui/PageHeader";

export default function ApplicabilityStatements({ access, onAccessChange }: {
  access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) => listStatements(access, before, signal), [access]);
  const accessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const statements = useScopeRecords(read, accessFailure);
  const [selected, setSelected] = useState<Statement>();
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [error, setError] = useState("");
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const addButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const cursor = statements.page?.nextBefore ?? null;

  useLayoutEffect(() => {
    if (hadForm.current && !formOpen && !selected) addButton.current?.focus();
    hadForm.current = formOpen;
  }, [formOpen, selected]);

  async function save(input: StatementInput) {
    const signal = statements.mutationSignal();
    if (!signal || signal.aborted || pending.current || !formOpen) return;
    pending.current = true;
    setBusy(true);
    setError("");
    const key = JSON.stringify(input);
    let requestId = requests.current.get(key);
    if (!requestId) {
      requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
      requests.current.set(key, requestId);
    }
    try {
      const saved = await createStatement(access, input, requestId, bounded(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      statements.remember(saved);
      setFormOpen(false);
      setSelected(saved);
      toast.done("Statement saved.");
    } catch (failure) {
      if (signal.aborted || statements.rejectScope(failure)) return;
      if (failure instanceof ControlApiError && failure.status === 409 && failure.code === "request_id_reused") {
        requests.current.delete(key);
        setError("This request conflicts with an existing statement. Try saving again.");
      } else {
        setError("Could not save the statement. Try again.");
      }
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function openForm() {
    setSelected(undefined);
    setError("");
    setFormOpen(true);
  }

  if (statements.status === "unavailable") {
    return (
      <EmptyState title="Applicability statements unavailable" headingLevel={2}
        actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
    );
  }
  if (!statements.page && statements.status === "loading") return <WorkspacePending view="applicability-statements" />;

  return (
    <VStack gap={4} style={{ overflowWrap: "anywhere" }}>
      {statements.page && !formOpen && (
        <PageHeaderActions>
          <Button ref={addButton} label="New statement" variant="primary" isDisabled={statements.status === "loading"} onClick={openForm} />
        </PageHeaderActions>
      )}
      {formOpen && <StatementForm access={access} busy={busy} error={error} onAccessError={statements.rejectScope}
        save={(input) => void save(input)} cancel={() => setFormOpen(false)} />}
      {statements.page && !formOpen && (
        statements.page.items.length ? (
          <List aria-label="Applicability statements" density="compact" hasDividers>
            {statements.page.items.map((statement) => (
              <ListItem key={statement.id} label={
                <Button label={statement.title} variant="ghost" aria-current={selected?.id === statement.id ? "true" : undefined}
                  onClick={() => setSelected((current) => current?.id === statement.id ? current : statement)} />
              } description={(
                <VStack gap={1}>
                  <Text type="supporting">{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
                  <ScopeRecordTime member={statement.createdBy ?? statement.createdByMemberId} timestamp={statement.createdAt} label="Recorded by" />
                </VStack>
              )} />
            ))}
          </List>
        ) : (
          <EmptyState title="No applicability statements yet" headingLevel={2}
            description="Record which controls apply to the program and why in a new statement."
            actions={<Button label="New statement" variant="secondary" isDisabled={statements.status === "loading"} onClick={openForm} />} />
        )
      )}
      {!formOpen && (
        <ScopePageActions label="statements" status={statements.status} hasOlder={cursor !== null}
          load={() => void statements.load(cursor)} />
      )}
      {selected && !formOpen && <StatementDetail key={selected.id} access={access} statement={selected} onAccessError={statements.rejectScope} />}
    </VStack>
  );
}
