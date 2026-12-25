import { Button } from "@astryxdesign/core/Button";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { PageHeaderMenu } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { meets } from "../workspace-session/capabilities";
import { EvidenceArchiveDialog } from "./EvidenceArchiveDialog";
import type { ArchiveSubject } from "./transport";

/** Whether the member may take this evidence away as a ZIP, as the API's routes admit them. */
function mayExport(access: WorkspaceAccess, subject: ArchiveSubject): boolean {
  if (access.workspaceId === "demo" || !meets(access, "contribution:own_controls")) return false;
  return subject.kind === "control" || meets(access, "program_management:workspace");
}

/**
 * The evidence export of a framework's or a control's page: `button` for the page header, `menu` where another
 * action needs that room, or `open` for an item of a menu the page already has, and the `dialog` for the page's overlays. Without a subject, or for a member who may not export it, all are absent.
 */
export function useEvidenceExport(access: WorkspaceAccess, subject: ArchiveSubject | undefined): {
  button?: ReactNode;
  menu?: ReactNode;
  open?: () => void;
  dialog?: ReactNode;
} {
  const { t } = useTranslation("controls-frameworks");
  const [isOpen, setIsOpen] = useState(false);
  if (!subject || !mayExport(access, subject)) return {};
  const open = () => setIsOpen(true);
  return {
    open,
    button: <Button key="export-evidence" label={t("exportEvidence")} variant="secondary" onClick={open} />,
    menu: (
      <PageHeaderMenu key="export-evidence" label={t("moreFrameworkActions")} items={[{ label: t("exportEvidence"), onClick: open }]} />
    ),
    dialog: (
      <OverlayPresence value={isOpen}>
        <EvidenceArchiveDialog access={access} subject={subject} isOpen onClose={() => setIsOpen(false)} />
      </OverlayPresence>
    ),
  };
}
