import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listControls, type Control } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { mapControl, newRequestId, type PackKey, type Requirement } from "./transport";

export default function MapControlDrawer({ access, pack, requirement, isOpen, onClose, onMapped, onScopeFailure }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirement: Requirement;
  isOpen: boolean;
  onClose: () => void;
  onMapped: (controlTitle: string) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const [controls, setControls] = useState<Control[]>();
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [controlId, setControlId] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);

  async function load(before: string | null) {
    const signal = lifetime.current?.signal;
    if (!signal) return;
    setLoadError(false);
    try {
      const page = await listControls(access, before, bounded(signal));
      if (signal.aborted) return;
      setControls((current) => [...(before ? current ?? [] : []), ...page.controls]);
      setNextBefore(page.nextBefore);
    } catch (failure) {
      if (!signal.aborted && !onScopeFailure(failure)) setLoadError(true);
    }
  }

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setControlId(undefined);
    setError("");
    void load(null);
    return () => controller.abort();
  }, [isOpen]); // eslint-disable-line react-hooks/exhaustive-deps

  const mapped = new Set(requirement.controls.map((control) => control.controlId));
  const options = (controls ?? []).map((control) => ({
    value: control.id, label: control.title, disabled: mapped.has(control.id),
    description: mapped.has(control.id) ? "Already mapped" : control.ownerMemberId,
  }));

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !controlId || busy) return;
    const key = `${requirement.identifier}:${controlId}`;
    const requestId = requests.current.get(key) ?? newRequestId();
    requests.current.set(key, requestId);
    setBusy(true);
    setError("");
    try {
      await mapControl(access, pack, requirement.identifier, controlId, requestId, bounded(signal));
      requests.current.delete(key);
      onMapped(controls?.find((control) => control.id === controlId)?.title ?? "Control");
    } catch (failure) {
      if (!onScopeFailure(failure)) setError("Could not map the control. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer isOpen={isOpen} onOpenChange={(open) => { if (!open) onClose(); }} label="Map control" purpose="form"
      experimental={{ isFullWidthOnMobile: true }}>
      <VStack gap={4}>
        <DrawerHeader title="Map control" subtitle={`${requirement.identifier} ${requirement.title}`}
          onOpenChange={(open) => { if (!open) onClose(); }} />
        {error && <Banner status="error" role="alert" title={error} />}
        {loadError && (
          <Banner status="error" role="alert" title="Could not load controls."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void load(null)} />} />
        )}
        <Selector label="Control" options={options} value={controlId} onChange={(value) => setControlId(value ?? undefined)}
          hasSearch isDisabled={busy || !controls} placeholder={controls ? "Choose a control" : "Loading controls"}
          emptyText="No controls yet. Create a control in Controls first." width="100%" />
        {nextBefore && <Button label="Load more controls" variant="ghost" onClick={() => void load(nextBefore)} />}
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Button label="Map control" isDisabled={!controlId || busy} isLoading={busy} onClick={() => void submit()} />
          <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
          {!controlId && <Text type="supporting">Choose a control to map.</Text>}
        </HStack>
      </VStack>
    </Drawer>
  );
}
