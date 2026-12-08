import { Button } from "@astryxdesign/core/Button";
import { Field } from "@astryxdesign/core/Field";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ExactControlPicker from "../controls/ExactControlPicker";
import type { Control } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { Actions, ContentStack, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";

export default function CompensatingControlPicker({ access, pinned, disabled, onPin, onRemove, onAccessError }: {
  access: WorkspaceAccess; pinned?: Control; disabled: boolean;
  onPin: (control: Control) => void; onRemove: () => void; onAccessError: (error?: ApiError) => void;
}) {
  const [open, setOpen] = useState(false);
  const chooseButton = useRef<HTMLButtonElement>(null);
  const removeButton = useRef<HTMLButtonElement>(null);
  const previouslyPinned = useRef(false);
  const fieldId = useId();
  const labelId = useId();
  const pickerId = useId();
  const handleAccessError = useCallback((failure: unknown) => onAccessError(failure instanceof ApiError ? failure : undefined), [onAccessError]);
  useLayoutEffect(() => {
    if (pinned && !previouslyPinned.current) removeButton.current?.focus();
    if (!pinned && previouslyPinned.current) chooseButton.current?.focus();
    previouslyPinned.current = Boolean(pinned);
  }, [pinned]);

  return (
    <ContentStack as="section" aria-label="Compensating control">
      <Field label="Compensating control" inputID={fieldId} labelID={labelId} isGroupLabel isOptional
        description="An existing control revision that mitigates this failed check." isDisabled={disabled}>
        {pinned ? (
          <TightStack>
            <Text type="label">{pinned.title}</Text>
            <Text type="supporting" color="secondary">Control revision {pinned.revision}</Text>
            <WrittenText as="p">{pinned.scope}</WrittenText>
            <Actions stretchBelow="narrow">
              <Button ref={removeButton} id={fieldId} type="button" label="Remove compensating control" variant="ghost"
                isDisabled={disabled} onClick={onRemove} />
            </Actions>
          </TightStack>
        ) : (
          <Actions stretchBelow="narrow">
            <Button ref={chooseButton} id={fieldId} type="button"
              label={open ? "Hide control choices" : "Choose compensating control"}
              variant="secondary" isDisabled={disabled}
              aria-expanded={open} aria-controls={open ? pickerId : undefined} onClick={() => setOpen((current) => !current)} />
          </Actions>
        )}
      </Field>
      {!pinned && open && (
        <ContentStack id={pickerId}>
          <ExactControlPicker access={access} disabled={disabled} onAccessError={handleAccessError} actions={(selected, locked, describedBy) => (
            <Actions stretchBelow="narrow">
              <Button type="button" label="Pin compensating control" variant="secondary"
                aria-describedby={describedBy} isDisabled={locked || !selected} onClick={() => {
                  if (!selected || locked) return;
                  setOpen(false);
                  onPin(selected);
                }} />
            </Actions>
          )} />
        </ContentStack>
      )}
    </ContentStack>
  );
}
