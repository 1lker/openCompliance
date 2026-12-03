import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import type { FormEvent, ReactNode } from "react";

const drawerWidth = 520;

export default function PolicyFormDrawer({ isOpen, title, subtitle, submitLabel, busy, error, onSubmit, onCancel, children }: {
  isOpen: boolean;
  title: string;
  subtitle?: string;
  submitLabel: string;
  busy: boolean;
  error: string;
  onSubmit: () => void;
  onCancel: () => void;
  children: ReactNode;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!busy) onSubmit();
  }

  return (
    <Drawer isOpen={isOpen} label={title} purpose="form" side="end" width={drawerWidth}
      experimental={{ isFullWidthOnMobile: true }} onOpenChange={(open) => { if (!open && !busy) onCancel(); }}>
      <form noValidate onSubmit={submit} className="policy-form">
        <Layout
          header={<DrawerHeader title={title} subtitle={subtitle} hasDivider onOpenChange={busy ? undefined : () => onCancel()} />}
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
              <HStack gap={2} justify="end" wrap="wrap">
                <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
                <Button type="submit" label={submitLabel} variant="primary" isLoading={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Drawer>
  );
}
