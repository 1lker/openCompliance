import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ExactControlPicker from "../controls/ExactControlPicker";
import type { Control } from "../controls/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";

export default function CompensatingControlPicker({ access, pinned, disabled, onPin, onRemove, onAccessError }: {
  access: WorkspaceAccess; pinned?: Control; disabled: boolean;
  onPin: (control: Control) => void; onRemove: () => void; onAccessError: (error?: ApiError) => void;
}) {
  const [open, setOpen] = useState(false);
  const narrow = useIsNarrow();
  const chooseButton = useRef<HTMLButtonElement>(null);
  const removeButton = useRef<HTMLButtonElement>(null);
  const previouslyPinned = useRef(false);
  const pickerId = useId();
  const handleAccessError = useCallback((failure: unknown) => onAccessError(failure instanceof ApiError ? failure : undefined), [onAccessError]);
  useLayoutEffect(() => {
    if (pinned && !previouslyPinned.current) removeButton.current?.focus();
    if (!pinned && previouslyPinned.current) chooseButton.current?.focus();
    previouslyPinned.current = Boolean(pinned);
  }, [pinned]);

  return (
    <VStack as="section" aria-label="Compensating control" gap={2}>
      {pinned ? (
        <VStack gap={2} hAlign={narrow ? undefined : "start"}>
          <Text type="label">{pinned.title}</Text>
          <Text type="supporting" color="secondary">Control revision {pinned.revision}</Text>
          <Text as="p" className="auditor-prose">{pinned.scope}</Text>
          <Button ref={removeButton} type="button" label="Remove compensating control" variant="ghost"
            width={narrow ? "100%" : undefined} className="exception-action" isDisabled={disabled} onClick={onRemove} />
        </VStack>
      ) : (
        <VStack hAlign={narrow ? undefined : "start"}>
          <Button ref={chooseButton} type="button" label={open ? "Hide control choices" : "Choose compensating control"}
            variant="secondary" width={narrow ? "100%" : undefined} className="exception-action" isDisabled={disabled}
            aria-expanded={open} aria-controls={open ? pickerId : undefined} onClick={() => setOpen((current) => !current)} />
        </VStack>
      )}
      {!pinned && open && (
        <VStack id={pickerId}>
          <ExactControlPicker access={access} disabled={disabled} onAccessError={handleAccessError} actions={(selected, locked, describedBy) => (
            <VStack hAlign={narrow ? undefined : "start"}>
              <Button type="button" label="Pin compensating control" variant="secondary" width={narrow ? "100%" : undefined}
                className="exception-action" aria-describedby={describedBy} isDisabled={locked || !selected} onClick={() => {
                  if (!selected || locked) return;
                  setOpen(false);
                  onPin(selected);
                }} />
            </VStack>
          )} />
        </VStack>
      )}
    </VStack>
  );
}
