import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import ControlScopeAssignments from "../program-scope/ControlScopeAssignments";
import { WorkspacePending } from "../WorkspaceFeedback";
import ControlDefinitionForm from "./ControlDefinitionForm";
import ControlEvidence from "./ControlEvidence";
import ControlEvidenceRequests from "./ControlEvidenceRequests";
import { applicabilityLabel, ControlFields, ControlOwner } from "./ControlFields";
import ControlFrameworkReferences from "./ControlFrameworkReferences";
import ControlHistory from "./ControlHistory";
import ControlManualEvidence from "./ControlManualEvidence";
import type { Control } from "./transport";
import { useControlRegister } from "./useControlRegister";

export default function ControlRegister({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, paging, receiptRefresh, refreshReplayed, loadOlder, save, revise, loadLatest, handleHistoryError, retry } =
    useControlRegister(access, onAccessChange);
  const [form, setForm] = useState<"new" | Control>();
  const [selectedId, setSelectedId] = useState<string>();
  const [showHistory, setShowHistory] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);
  const [showEvidenceRequests, setShowEvidenceRequests] = useState(false);
  const [showManualEvidence, setShowManualEvidence] = useState(false);
  const [showFrameworkReferences, setShowFrameworkReferences] = useState(false);
  const [showScopeAssignments, setShowScopeAssignments] = useState(false);
  const [staleManualPins, setStaleManualPins] = useState<Set<string>>(() => new Set());
  const [staleEvidenceRequestPins, setStaleEvidenceRequestPins] = useState<Set<string>>(() => new Set());
  const [staleFrameworkPins, setStaleFrameworkPins] = useState<Set<string>>(() => new Set());
  const [staleScopePins, setStaleScopePins] = useState<Set<string>>(() => new Set());
  const [announcement, setAnnouncement] = useState("");
  const newControl = useRef<HTMLButtonElement>(null);
  const editControl = useRef<HTMLButtonElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const pendingFocus = useRef<"new" | "edit" | "detail" | undefined>(undefined);
  const editing = form === "new" ? undefined : form;
  const selected = state.kind === "ready" ? state.controls.find(({ id }) => id === selectedId) : undefined;
  const selectedPin = selected && `${selected.id}:${selected.revision}`;

  function openDetail(control: Control) {
    if (control.id !== selectedId) {
      if (editing) setForm(undefined);
      setShowHistory(false);
      setShowEvidence(false);
      setShowEvidenceRequests(false);
      setShowManualEvidence(false);
      setShowFrameworkReferences(false);
      setShowScopeAssignments(false);
    }
    setSelectedId(control.id);
    if (control.id === selectedId && detailHeading.current) {
      detailHeading.current.focus();
    } else {
      pendingFocus.current = "detail";
    }
  }

  async function reloadSelectedControl(signal: AbortSignal) {
    if (!selected) return;
    const latest = await loadLatest(selected, signal);
    if (latest && !signal.aborted) detailHeading.current?.focus();
  }

  function loadSavedControl(receipt: Control) {
    void refreshReplayed(receipt, (current) => {
      setAnnouncement(receipt.revision === 1 ? "Control saved." : "Control revision saved.");
      openDetail(current);
    });
  }

  useLayoutEffect(() => {
    const target = pendingFocus.current;
    const element = target === "detail" ? detailHeading.current
      : target === "edit" ? editControl.current
      : target === "new" ? newControl.current
      : null;
    if (element) {
      pendingFocus.current = undefined;
      element.focus();
    }
  }, [form, receiptRefresh, selected]);

  if (state.kind === "loading") return <WorkspacePending view="controls" />;
  if (state.kind === "unavailable") {
    return <EmptyState title="Controls unavailable" headingLevel={2} description="Controls are unavailable in this workspace scope." />;
  }
  if (state.kind === "error") {
    return <Banner status="error" role="alert" title="Could not load controls" endContent={<Button label="Retry" onClick={retry} />} />;
  }
  if (receiptRefresh) {
    const failed = receiptRefresh.kind === "error";
    return (
      <Banner
        status={failed ? "warning" : "info"}
        role={failed ? "alert" : "status"}
        title={`Revision ${receiptRefresh.receipt.revision} was saved`}
        description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
        endContent={failed ? (
          <Button label="Retry loading current revision" onClick={() => loadSavedControl(receiptRefresh.receipt)} />
        ) : undefined}
      />
    );
  }
  if (state.kind !== "ready") return null;

  return (
    <VStack gap={5} style={{ overflowWrap: "anywhere" }}>
      {form ? (
        <ControlDefinitionForm
          key={editing ? `${editing.id}:${editing.revision}` : "new"}
          access={access}
          initial={editing}
          onAccessChange={onAccessChange}
          save={editing ? (definition, requestId, signal) => revise(editing, definition, requestId, signal) : save}
          onLoadLatest={editing ? async (signal) => {
            const latest = await loadLatest(editing, signal);
            if (!signal.aborted && latest) setForm(latest);
          } : undefined}
          onSaved={({ status, control }) => {
            setForm(undefined);
            if (status === 200) {
              setShowHistory(false);
              loadSavedControl(control);
            } else {
              setAnnouncement(editing ? "Control revision saved." : "Control saved.");
              openDetail(control);
            }
          }}
          onCancel={() => {
            pendingFocus.current = editing ? "edit" : "new";
            setForm(undefined);
          }}
        />
      ) : (
        <VStack hAlign="start">
          <Button ref={newControl} label="New control" onClick={() => { setAnnouncement(""); setForm("new"); }} />
        </VStack>
      )}
      {announcement && <Text as="p" role="status">{announcement}</Text>}
      {state.controls.length ? (
        <VStack as="section" aria-label="Control definitions" gap={3}>
          <Table
            aria-label="Control definitions"
            data={state.controls}
            idKey="id"
            density="compact"
            columns={[
              {
                key: "title",
                header: "Control",
                width: proportional(1, { minWidth: 148 }),
                renderCell: (control) => (
                  <Button
                    label={control.title}
                    aria-current={control.id === selectedId ? "true" : undefined}
                    variant={control.id === selectedId ? "secondary" : "ghost"}
                    onClick={() => openDetail(control)}
                  />
                ),
              },
              { key: "owner", header: "Owner", width: proportional(1, { minWidth: 132 }), renderCell: (control) => <ControlOwner control={control} /> },
              { key: "applicability", header: "Applicability", width: pixel(112), renderCell: applicabilityLabel },
              {
                key: "nextReview",
                header: "Next review",
                width: pixel(132),
                renderCell: (control) => <time dateTime={control.nextReviewOn}>{control.nextReviewOn}</time>,
              },
            ]}
          />
          {paging === "error" && <Text as="p" role="alert">Could not load older controls.</Text>}
          {state.nextBefore && (
            <VStack hAlign="start">
              <Button
                label={paging === "error" ? "Retry loading older controls" : "Load older controls"}
                variant="secondary"
                isLoading={paging === "loading"}
                onClick={() => void loadOlder()}
              />
            </VStack>
          )}
        </VStack>
      ) : !form && (
        <EmptyState title="No controls yet" headingLevel={2} description="Create a control definition to record its owner, scope, and next review date." />
      )}
      {selected && !editing && (
        <>
          <Divider />
          <VStack as="section" aria-labelledby="control-detail-heading" gap={3}>
            <Heading level={2} id="control-detail-heading" tabIndex={-1} ref={detailHeading}>{selected.title}</Heading>
            <Text as="p" color="secondary">Revision {selected.revision}</Text>
            <ControlFields control={selected} />
            <HStack gap={2} wrap="wrap">
              <Button
                ref={editControl}
                label="Edit control"
                variant="secondary"
                isDisabled={Boolean(form)}
                onClick={() => { setAnnouncement(""); setForm(selected); }}
              />
              <Button
                label={showHistory ? "Hide revision history" : "View revision history"}
                variant="ghost"
                aria-expanded={showHistory}
                aria-controls={showHistory ? "control-history" : undefined}
                onClick={() => setShowHistory((visible) => !visible)}
              />
              <Button
                label={showEvidence ? "Hide linked evidence" : "View linked evidence"}
                variant="ghost"
                aria-expanded={showEvidence}
                aria-controls={showEvidence ? "control-evidence" : undefined}
                onClick={() => setShowEvidence((visible) => !visible)}
              />
              <Button
                label={showManualEvidence ? "Hide manual evidence" : "View manual evidence"}
                variant="ghost"
                aria-expanded={showManualEvidence}
                aria-controls={showManualEvidence ? "control-manual-evidence" : undefined}
                onClick={() => setShowManualEvidence((visible) => !visible)}
              />
              <Button
                label={showEvidenceRequests ? "Hide evidence requests" : "View evidence requests"}
                variant="ghost"
                aria-expanded={showEvidenceRequests}
                aria-controls={showEvidenceRequests ? "control-evidence-requests" : undefined}
                onClick={() => setShowEvidenceRequests((visible) => !visible)}
              />
              <Button
                label={showFrameworkReferences ? "Hide framework references" : "View framework references"}
                variant="ghost"
                aria-expanded={showFrameworkReferences}
                aria-controls={showFrameworkReferences ? "control-framework-references" : undefined}
                onClick={() => setShowFrameworkReferences((visible) => !visible)}
              />
              <Button
                label={showScopeAssignments ? "Hide scope assignments" : "View scope assignments"}
                variant="ghost"
                aria-expanded={showScopeAssignments}
                aria-controls={showScopeAssignments ? "control-scope-assignments" : undefined}
                onClick={() => setShowScopeAssignments((visible) => !visible)}
              />
            </HStack>
            {showHistory && (
              <ControlHistory
                key={`${selected.id}:${selected.revision}`}
                access={access}
                controlId={selected.id}
                onAccessError={handleHistoryError}
              />
            )}
            {showEvidence && (
              <ControlEvidence
                key={`${selected.id}:${selected.revision}`}
                access={access}
                control={selected}
                onAccessError={handleHistoryError}
                onReloadControl={reloadSelectedControl}
              />
            )}
            {showManualEvidence && selectedPin && (
              <ControlManualEvidence
                key={`manual:${selectedPin}`}
                access={access}
                control={selected}
                needsReload={staleManualPins.has(selectedPin)}
                onAccessError={handleHistoryError}
                onReloadControl={reloadSelectedControl}
                onStaleControl={() => setStaleManualPins((pins) => new Set([...pins, selectedPin]))}
              />
            )}
            {showEvidenceRequests && selectedPin && (
              <ControlEvidenceRequests
                key={`requests:${selectedPin}`}
                access={access}
                control={selected}
                needsReload={staleEvidenceRequestPins.has(selectedPin)}
                onAccessError={handleHistoryError}
                onReloadControl={reloadSelectedControl}
                onStaleControl={() => setStaleEvidenceRequestPins((pins) => new Set([...pins, selectedPin]))}
              />
            )}
            {showFrameworkReferences && selectedPin && (
              <ControlFrameworkReferences
                key={`framework:${selectedPin}`}
                access={access}
                control={selected}
                needsReload={staleFrameworkPins.has(selectedPin)}
                onAccessError={handleHistoryError}
                onReloadControl={reloadSelectedControl}
                onStaleControl={() => setStaleFrameworkPins((pins) => new Set([...pins, selectedPin]))}
              />
            )}
            {showScopeAssignments && selectedPin && (
              <ControlScopeAssignments
                key={`scope:${selectedPin}`}
                access={access}
                control={selected}
                needsReload={staleScopePins.has(selectedPin)}
                onAccessError={handleHistoryError}
                onReloadControl={reloadSelectedControl}
                onStaleControl={() => setStaleScopePins((pins) => new Set([...pins, selectedPin]))}
              />
            )}
          </VStack>
        </>
      )}
    </VStack>
  );
}
