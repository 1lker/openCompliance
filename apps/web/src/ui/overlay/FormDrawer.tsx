import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { useState, type FormEvent, type ReactNode } from "react";

/** The drawer every create and edit uses (DESIGN.md 1.6): `default` keeps the Astryx width, `wide` is half the viewport. */
export function FormDrawer({ title, subtitle, size = "default", isOpen = true, onClose, onSubmit, submitLabel, isSubmitting,
  isDirty, error, disabledReason, children }: {
  title: string;
  subtitle?: string;
  size?: "default" | "wide";
  isOpen?: boolean;
  onClose: () => void;
  /** Absent when the drawer only shows a record and offers no single save. */
  onSubmit?: () => void;
  submitLabel?: string;
  isSubmitting: boolean;
  isDirty: boolean;
  error?: string;
  disabledReason?: string;
  children: ReactNode;
}) {
  const [confirming, setConfirming] = useState(false);

  function requestClose() {
    if (isSubmitting) return;
    if (isDirty) setConfirming(true);
    else onClose();
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isSubmitting && !disabledReason) onSubmit?.();
  }

  return (
    <Drawer isOpen={isOpen} label={title} purpose="form" side="end" width={size === "wide" ? "50%" : undefined}
      experimental={{ isFullWidthOnMobile: true }} onOpenChange={(open) => { if (!open) requestClose(); }}>
      <form noValidate onSubmit={submit}>
        <Layout
          header={<DrawerHeader title={title} subtitle={subtitle} hasDivider onOpenChange={isSubmitting ? undefined : requestClose} />}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                {children}
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                {disabledReason && <Text type="supporting">{disabledReason}</Text>}
                <Button label="Cancel" variant="ghost" isDisabled={isSubmitting} onClick={requestClose} />
                {onSubmit && submitLabel && (
                  <Button type="submit" label={submitLabel} variant="primary" isLoading={isSubmitting} isDisabled={Boolean(disabledReason)} />
                )}
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
      {confirming && (
        <AlertDialog isOpen onOpenChange={(open) => { if (!open) setConfirming(false); }}
          title="Discard changes?" description={`What you entered in ${title} will be lost.`}
          actionLabel="Discard changes" cancelLabel="Keep editing"
          onAction={() => { setConfirming(false); onClose(); }} />
      )}
    </Drawer>
  );
}
