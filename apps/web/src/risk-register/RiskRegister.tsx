import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { WorkspacePending } from "../WorkspaceFeedback";
import RiskAcceptanceSection from "./RiskAcceptanceSection";
import RiskExceptions from "./RiskExceptions";
import RiskForm from "./RiskForm";
import RiskHistory from "./RiskHistory";
import RiskSnapshot from "./RiskSnapshot";
import TreatmentControls from "./TreatmentControls";
import type { Risk } from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";
import { useRiskRegister } from "./useRiskRegister";
import { PageHeaderActions } from "../ui/PageHeader";

export default function RiskRegister({ access, onAccessChange }: {
  access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useRiskRegister(access, onAccessChange);
  const { records } = vm;
  const openerId = useRef<string | undefined>(undefined);
  const previouslyOpen = useRef(false);
  const savedHeading = useRef<HTMLDivElement>(null);
  const wasReceipt = useRef(false);
  const formOpen = vm.form !== undefined;
  const receiving = vm.receipt !== undefined;
  const [treatmentId, setTreatmentId] = useState<string>();
  const [staleTreatmentPins, setStaleTreatmentPins] = useState<Set<string>>(() => new Set());
  const loading = records.status === "loading";
  const cursor = records.page?.nextBefore ?? null;
  const acceptanceHost: AcceptanceHost = {
    mutationSignal: records.mutationSignal, rejectScope: records.rejectScope, remember: vm.remember, reloadRisk: vm.reloadRisk,
  };

  useLayoutEffect(() => {
    if ((previouslyOpen.current && !formOpen && !receiving) || (wasReceipt.current && !receiving)) {
      if (openerId.current) document.getElementById(openerId.current)?.focus();
    }
    if (!wasReceipt.current && receiving) savedHeading.current?.focus();
    previouslyOpen.current = formOpen;
    wasReceipt.current = receiving;
  }, [formOpen, receiving]);

  function edit(risk: "new" | Risk, id: string) {
    openerId.current = id;
    setTreatmentId(undefined);
    vm.openForm(risk);
  }

  if (records.status === "unavailable") {
    return <EmptyState title="Risk register unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!records.page && loading) return <WorkspacePending view="risk-register" />;
  if (vm.receipt) {
    const failed = vm.receipt.state === "error";
    return (
      <VStack ref={savedHeading} tabIndex={-1}>
        <Banner status={failed ? "warning" : "info"} role={failed ? "alert" : "status"}
          title={`Risk revision ${vm.receipt.risk.revision} was saved`}
          description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
          endContent={failed ? <Button label="Retry" onClick={vm.retryReceipt} /> : undefined} />
      </VStack>
    );
  }

  return (
    <VStack gap={4} style={{ overflowWrap: "anywhere" }}>
      {records.page && !formOpen && (
        <PageHeaderActions>
          <Button id="add-risk" label="Add risk" variant="primary" isDisabled={loading} onClick={() => edit("new", "add-risk")} />
        </PageHeaderActions>
      )}
      {formOpen && (
        <RiskForm key={vm.initial ? `${vm.initial.id}:${vm.initial.revision}` : "new"} access={access}
          initial={vm.initial} busy={vm.busy} conflict={vm.conflict} error={vm.error}
          onOwnerAccessError={(failure) => records.rejectScope(failure ?? new ControlScopeError())}
          onScopeAccessError={records.rejectScope} save={(input) => void vm.save(input)}
          reload={() => void vm.reload()} cancel={vm.closeForm} />
      )}
      {records.page?.items.length ? (
        <List aria-label="Recorded risks" hasDividers>
          {records.page.items.map((risk) => {
            const historyOpen = vm.history?.id === risk.id;
            const treatmentOpen = treatmentId === risk.id;
            const treatmentPin = `${risk.id}:${risk.revision}`;
            const editId = `reassess-risk-${risk.id}`;
            return (
              <ListItem key={risk.id} label={<Text weight="semibold">{risk.title}</Text>} description={(
                <VStack gap={2}>
                  <Text type="supporting">Revision {risk.revision}</Text>
                  <RiskSnapshot risk={risk} />
                  <RiskAcceptanceSection access={access} risk={risk} host={acceptanceHost} disabled={formOpen || loading} />
                  <RiskExceptions exceptions={risk.exceptions} />
                  <HStack wrap="wrap" gap={2}>
                    <Button id={editId} label="Reassess risk" variant="secondary" isDisabled={formOpen || loading}
                      onClick={() => edit(risk, editId)} />
                    <Button label={historyOpen ? "Hide risk history" : "View risk history"} variant="ghost"
                      aria-expanded={historyOpen} aria-controls={historyOpen ? "risk-history" : undefined}
                      isDisabled={formOpen || loading} onClick={() => { setTreatmentId(undefined); vm.toggleHistory(risk.id); }} />
                    <Button label={treatmentOpen ? "Hide treatment controls" : "View treatment controls"} variant="ghost"
                      aria-expanded={treatmentOpen} aria-controls={treatmentOpen ? "risk-treatment-controls" : undefined}
                      isDisabled={formOpen || loading} onClick={() => {
                        if (vm.history) vm.toggleHistory(vm.history.id);
                        setTreatmentId(treatmentOpen ? undefined : risk.id);
                      }} />
                  </HStack>
                  {treatmentOpen && (
                    <TreatmentControls key={treatmentPin} access={access} risk={risk} needsReload={staleTreatmentPins.has(treatmentPin)}
                      onAccessError={records.rejectScope} onStaleRisk={() => setStaleTreatmentPins((previous) => new Set([...previous, treatmentPin]))}
                      onReloadRisk={(signal) => vm.reloadRisk(risk, signal)} />
                  )}
                </VStack>
              )} />
            );
          })}
        </List>
      ) : records.page && !formOpen && (
        <EmptyState title="No risks yet" headingLevel={2}
          description="Add a risk with its owner, likelihood, impact and how it is treated." />
      )}
      <ScopePageActions label="risks" status={records.status} hasOlder={cursor !== null}
        disabled={formOpen} load={() => void records.load(cursor)} />
      {vm.history && (
        <RiskHistory key={vm.history.id} current={vm.history} access={access} onAccessError={records.rejectScope} />
      )}
    </VStack>
  );
}
