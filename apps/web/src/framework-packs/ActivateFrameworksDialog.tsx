import { AlertDialog } from "@astryxdesign/core/AlertDialog";

/** What activating a framework does, said before anyone activates one. */
export const ACTIVATION_EXPLAINED =
  "Activating lists a framework's requirements and shows which of them have no control. It creates no controls and changes none. You can deactivate it later on Frameworks; your mappings stay.";

/** The one confirmation before a framework is activated, on the Frameworks list and in the starter controls flow. */
export function ActivateFrameworksDialog({ names, isBusy, error, onConfirm, onCancel }: {
  /** The frameworks about to be activated. */
  names: readonly string[];
  isBusy: boolean;
  /** Why the last attempt failed; the dialog stays open so the person can try again. */
  error?: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const several = names.length > 1;
  return (
    <AlertDialog isOpen
      onOpenChange={(open) => { if (!open && !isBusy) onCancel(); }}
      title={several ? `Activate ${names.length} frameworks?` : `Activate ${names[0]}?`}
      description={[error, ACTIVATION_EXPLAINED].filter(Boolean).join(" ")}
      actionLabel={error ? "Try again" : several ? `Activate ${names.length} frameworks` : "Activate framework"}
      actionVariant="primary" isActionLoading={isBusy}
      onAction={onConfirm} />
  );
}
