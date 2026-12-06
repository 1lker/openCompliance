import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import type { ReactNode } from "react";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";

/**
 * The drawer every read-only side panel uses: a header with a close button, the content, and an optional
 * footer with end-aligned actions. It takes no input, so a scrim click closes it; a panel that takes input
 * is a `FormDrawer`. Astryx's `Drawer` is imported only under src/ui/overlay.
 */
export function InfoDrawer({ title, mark, subtitle, isOpen, onClose, isBusy = false, footer, children }: {
  title: string;
  /** The framework or connector the panel is about: its mark is drawn before the title. */
  mark?: MarkRef;
  subtitle?: string;
  isOpen: boolean;
  onClose: () => void;
  /** An action the panel started is running: closing waits until it ends. */
  isBusy?: boolean;
  /** Actions at the end of the footer. No footer shows when absent. */
  footer?: ReactNode;
  children: ReactNode;
}) {
  const close = (open: boolean) => { if (!open && !isBusy) onClose(); };

  return (
    <Drawer isOpen={isOpen} onOpenChange={close} label={title} purpose="info" experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title={mark ? <Mark {...mark} size="lg" inline>{title}</Mark> : title} subtitle={subtitle} onOpenChange={close} />}
        content={<LayoutContent><div className="oc-drawer-content">{children}</div></LayoutContent>}
        footer={footer ? (
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center" justify="end">{footer}</HStack>
          </LayoutFooter>
        ) : undefined}
      />
    </Drawer>
  );
}
