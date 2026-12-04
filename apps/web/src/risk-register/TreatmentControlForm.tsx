import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import ExactControlPicker from "../controls/ExactControlPicker";
import type { Control } from "../controls/transport";

export default function TreatmentControlForm({ access, riskRevision, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess; riskRevision: number; busy: boolean; error: string;
  onAccessError: (failure: unknown) => void; save: (control: Control) => void; cancel: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  return (
    <VStack as="section" aria-labelledby="add-treatment-control-heading" gap={3} maxWidth="42rem">
      <Heading id="add-treatment-control-heading" level={4} ref={heading} tabIndex={-1}>Add treatment control</Heading>
      <Text as="p" color="secondary">Risk revision {riskRevision}</Text>
      <ExactControlPicker access={access} disabled={busy} onAccessError={onAccessError} actions={(selected, locked, describedBy) => (
        <>
          {error && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap">
            <Button label="Link treatment control" isDisabled={locked || !selected} isLoading={busy}
              aria-describedby={describedBy} onClick={() => { if (selected && !locked) save(selected); }} />
            <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </HStack>
        </>
      )} />
    </VStack>
  );
}
