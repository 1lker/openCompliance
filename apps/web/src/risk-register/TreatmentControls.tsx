import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError, type Control } from "../controls/transport";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { bounded } from "../program-scope/useScopeRecords";
import { riskRegisterKeys } from "./queries";
import TreatmentControlForm from "./TreatmentControlForm";
import { attachTreatmentControl, listTreatmentControls } from "./treatmentControlTransport";
import type { Risk } from "./transport";

export default function TreatmentControls({ access, risk, needsReload, onAccessError, onStaleRisk, onReloadRisk }: {
  access: WorkspaceAccess; risk: Risk; needsReload: boolean; onAccessError: (failure: unknown) => void;
  onStaleRisk: () => void; onReloadRisk: (signal: AbortSignal) => Promise<unknown>;
}) {
  const id = risk.id;
  const read = useCallback((before: string | null, signal: AbortSignal) => listTreatmentControls(access, id, before, signal), [access, id]);
  const links = usePagedRecordsQuery(riskRegisterKeys.treatmentControls(access, id), read, onAccessError);
  const attach = useMutation({
    mutationFn: ({ control, signal }: { control: Control; signal: AbortSignal }) =>
      attachTreatmentControl(access, risk, control, signal),
    onSuccess: ({ link }) => links.remember(link),
  });
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const pending = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const loading = links.status === "loading";
  const cursor = links.page?.nextBefore ?? null;

  useLayoutEffect(() => { heading.current?.focus(); }, []);
  useLayoutEffect(() => {
    if (hadForm.current && !formOpen) (needsReload ? reloadButton : addButton).current?.focus();
    hadForm.current = formOpen;
  }, [formOpen, needsReload]);

  async function act(run: (signal: AbortSignal) => Promise<unknown>, onFailure: (failure: unknown) => void) {
    const signal = links.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (!signal.aborted && !links.rejectScope(failure)) onFailure(failure);
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function save(control: Control) {
    if (!formOpen || needsReload || !links.page) return;
    void act(async (signal) => {
      const result = await attach.mutateAsync({ control, signal: bounded(signal) });
      if (signal.aborted) return;
      setFormOpen(false);
      setConfirmation(result.status === 200 ? "Treatment control already linked." : "Treatment control linked.");
    }, (failure) => {
      if (failure instanceof ControlApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleRisk();
        setFormOpen(false);
      } else {
        setError("Could not link the treatment control. Try again.");
      }
    });
  }

  return (
    <VStack as="section" id="risk-treatment-controls" aria-labelledby="treatment-controls-heading" gap={3}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="treatment-controls-heading" level={3} ref={heading} tabIndex={-1}>Treatment controls</Heading>
        {!needsReload && links.page && !formOpen && (
          <Button ref={addButton} label="Add treatment control" isDisabled={loading}
            onClick={() => { setError(""); setConfirmation(""); setFormOpen(true); }} />
        )}
      </HStack>
      {needsReload && (
        <Banner status="warning" role="alert" title="The risk revision changed."
          description={error || "Reload the current risk revision, then select a control again."}
          endContent={<Button ref={reloadButton} label="Reload risk revision" variant="secondary" isLoading={busy} isDisabled={loading}
            onClick={() => void act(onReloadRisk, () => setError("Could not load the current risk revision."))} />} />
      )}
      {!needsReload && formOpen && (
        <TreatmentControlForm access={access} riskRevision={risk.revision} busy={busy} error={error}
          onAccessError={onAccessError} save={save} cancel={() => setFormOpen(false)} />
      )}
      {confirmation && <Text as="p" role="status">{confirmation}</Text>}
      {links.page?.items.length ? (
        <List aria-label="Linked treatment controls" hasDividers>
          {links.page.items.map((link) => (
            <ListItem key={link.id} label={<Text weight="semibold">{link.controlTitle}</Text>} description={(
              <VStack gap={1}>
                <Text type="supporting">Control <Code>{link.controlId}</Code> · Control revision {link.controlRevision} · Risk revision {link.riskRevision}</Text>
                <ScopeRecordTime member={link.linkedByMemberId} timestamp={link.linkedAt} label="Linked by" />
              </VStack>
            )} />
          ))}
        </List>
      ) : links.page && <Text as="p" color="secondary">No treatment controls linked.</Text>}
      <ScopePageActions label="treatment controls" status={links.status} hasOlder={cursor !== null}
        disabled={busy || formOpen} load={() => void links.load(cursor)} />
    </VStack>
  );
}
