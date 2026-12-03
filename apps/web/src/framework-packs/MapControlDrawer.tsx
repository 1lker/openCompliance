import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listControls, type Control } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { mapControl, newRequestId, type PackKey, type Requirement } from "./transport";

export type MapStart = { requirement: string | null; controlId: string | null };

export default function MapControlDrawer({ access, pack, requirements, start, isOpen, onClose, onMapped, onScopeFailure }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirements: Requirement[];
  start: MapStart;
  isOpen: boolean;
  onClose: () => void;
  onMapped: (requirementIdentifier: string, controlTitle: string) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const [controls, setControls] = useState<Control[]>();
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [requirementId, setRequirementId] = useState<string>();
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
    setRequirementId(start.requirement ?? undefined);
    setControlId(start.controlId ?? undefined);
    setError("");
    void load(null);
    return () => controller.abort();
  }, [isOpen]); // eslint-disable-line react-hooks/exhaustive-deps

  const mappable = requirements.filter((requirement) => requirement.state !== "section");
  const chosen = mappable.find((requirement) => requirement.identifier === requirementId);
  const mapped = new Set(chosen?.controls.map((control) => control.controlId));
  const requirementOptions = mappable.map((requirement) => ({
    value: requirement.identifier, label: `${requirement.identifier} ${requirement.title}`,
  }));
  const controlOptions = (controls ?? []).map((control) => ({
    value: control.id, label: control.title, disabled: mapped.has(control.id),
    description: mapped.has(control.id) ? "Already mapped to this requirement" : undefined,
  }));
  const missing = !requirementId ? "Choose a requirement." : !controlId ? "Choose a control."
    : mapped.has(controlId) ? "This control is already mapped to the requirement." : "";

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !requirementId || !controlId || busy) return;
    const key = `${requirementId}:${controlId}`;
    const requestId = requests.current.get(key) ?? newRequestId();
    requests.current.set(key, requestId);
    setBusy(true);
    setError("");
    try {
      await mapControl(access, pack, requirementId, controlId, requestId, bounded(signal));
      requests.current.delete(key);
      onMapped(requirementId, controls?.find((control) => control.id === controlId)?.title ?? "Control");
    } catch (failure) {
      if (!onScopeFailure(failure)) setError("Could not map the control. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer isOpen={isOpen} onOpenChange={(open) => { if (!open) onClose(); }} label="Map control" purpose="form"
      experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title="Map control" subtitle="Link a control to the requirement it covers."
          onOpenChange={(open) => { if (!open) onClose(); }} />}
        content={(
          <LayoutContent>
            <FormLayout defaultOptionality="required">
              {error && <Banner status="error" role="alert" title={error} />}
              {loadError && (
                <Banner status="error" role="alert" title="Could not load controls."
                  endContent={<Button label="Retry" variant="secondary" onClick={() => void load(null)} />} />
              )}
              <Selector label="Requirement" options={requirementOptions} value={requirementId}
                onChange={(value) => setRequirementId(value ?? undefined)}
                hasSearch isDisabled={busy} placeholder="Choose a requirement" width="100%" />
              <Selector label="Control" options={controlOptions} value={controlId} onChange={(value) => setControlId(value ?? undefined)}
                hasSearch isDisabled={busy || !controls} placeholder={controls ? "Choose a control" : "Loading controls"}
                emptyText="No controls yet. Create a control in Controls first." width="100%" />
              {nextBefore && <Button label="Load more controls" variant="ghost" onClick={() => void load(nextBefore)} />}
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Button label="Map control" variant="primary" isDisabled={missing !== "" || busy} isLoading={busy} onClick={() => void submit()} />
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
              {missing && <Text type="supporting">{missing}</Text>}
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
