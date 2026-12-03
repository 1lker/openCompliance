import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { scopeKinds } from "../program-scope/transport";
import { bounded, useScopeRecords } from "../program-scope/useScopeRecords";
import { WorkspacePending } from "../WorkspaceFeedback";
import RiskForm from "./RiskForm";
import { createRisk, listRisks, riskLevels, treatmentStrategies, type Risk, type RiskDefinition } from "./transport";

const plainText = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

function RiskRow({ risk }: { risk: Risk }) {
  return (
    <ListItem label={<Text weight="semibold">{risk.title}</Text>} description={(
      <VStack gap={2}>
        <Text as="p" style={plainText}>{risk.riskStatement}</Text>
        <HStack gap={3} wrap="wrap">
          <Text type="supporting">Owner <Code>{risk.ownerMemberId}</Code> · {risk.ownerActive ? "Active operator" : "Inactive operator"}</Text>
          <ScopeRecordTime member={risk.createdByMemberId} timestamp={risk.createdAt} label="Recorded by" />
        </HStack>
        {risk.scopeEntries.length > 0 && (
          <VStack gap={1}>
            <Text weight="semibold">Scope entries</Text>
            {risk.scopeEntries.map((entry) => (
              <Text key={entry.id} type="supporting">{entry.name} · {scopeKinds[entry.kind]} · <Code>{entry.id}</Code></Text>
            ))}
          </VStack>
        )}
        {(risk.likelihood || risk.impact) && (
          <HStack gap={3} wrap="wrap">
            {risk.likelihood && <Text type="supporting">Likelihood {riskLevels[risk.likelihood]}</Text>}
            {risk.impact && <Text type="supporting">Impact {riskLevels[risk.impact]}</Text>}
          </HStack>
        )}
        {risk.treatment && (
          <VStack gap={1}>
            <Text weight="semibold">Treatment plan · {treatmentStrategies[risk.treatment.strategy]}</Text>
            <Text as="p" style={plainText}>{risk.treatment.rationale}</Text>
          </VStack>
        )}
      </VStack>
    )} />
  );
}

export default function RiskRegister({ access, onAccessChange }: {
  access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) => listRisks(access, before, signal), [access]);
  const accessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const records = useScopeRecords(read, accessFailure);
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const addButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);

  useLayoutEffect(() => {
    if (hadForm.current && !formOpen) addButton.current?.focus();
    hadForm.current = formOpen;
  }, [formOpen]);

  async function save(input: RiskDefinition) {
    const signal = records.mutationSignal();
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
      const risk = await createRisk(access, input, requestId, bounded(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      records.remember(risk);
      setFormOpen(false);
      setSaved(true);
    } catch (failure) {
      if (signal.aborted || records.rejectScope(failure)) return;
      if (failure instanceof ControlApiError && failure.status === 409 && failure.code === "request_id_reused") {
        requests.current.delete(key);
        setError("This request conflicts with an existing risk. Try saving again.");
      } else {
        setError("Could not save the risk. Try again.");
      }
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  if (records.status === "unavailable") {
    return <EmptyState title="Risk register unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!records.page && records.status === "loading") return <WorkspacePending view="risk-register" />;
  const cursor = records.page?.nextBefore ?? null;

  return (
    <VStack gap={4} style={{ overflowWrap: "anywhere" }}>
      {records.page && !formOpen && (
        <VStack hAlign="start">
          <Button ref={addButton} label="Add risk" isDisabled={records.status === "loading"}
            onClick={() => { setError(""); setSaved(false); setFormOpen(true); }} />
        </VStack>
      )}
      {formOpen && (
        <RiskForm access={access} busy={busy} error={error}
          onOwnerAccessError={(failure) => records.rejectScope(failure ?? new ControlScopeError())}
          onScopeAccessError={records.rejectScope} save={(input) => void save(input)} cancel={() => setFormOpen(false)} />
      )}
      {saved && <Text as="p" role="status">Risk saved.</Text>}
      {records.page?.items.length ? (
        <List aria-label="Recorded risks" hasDividers>
          {records.page.items.map((risk) => <RiskRow key={risk.id} risk={risk} />)}
        </List>
      ) : records.page && !formOpen && <EmptyState title="No risks yet" headingLevel={2} />}
      <ScopePageActions label="risks" status={records.status} hasOlder={cursor !== null}
        disabled={formOpen} load={() => void records.load(cursor)} />
    </VStack>
  );
}
