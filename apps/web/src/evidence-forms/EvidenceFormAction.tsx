import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { lazy, Suspense, useState } from "react";
import { canPinDocumentToControl } from "../evidence-documents/controlPinning";
import { useEvidenceFormsAvailable } from "../evidence-documents/uploadRequests";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";

const EvidenceFormDrawer = lazy(() => import("./EvidenceFormDrawer"));

export function EvidenceFormAction() {
  const { t } = useTranslation("evidence-connectors");
  const { access, sessionKey } = useWorkspaceRoute();
  const [open, setOpen] = useState(false);
  if (!useEvidenceFormsAvailable() || !access || !canPinDocumentToControl(access)) return null;
  return (
    <>
      <Button label={t("evidence.newEvidenceForm")} variant="secondary" onClick={() => setOpen(true)} />
      {open && (
        <Suspense fallback={<Button label={t("evidence.openingForm")} isLoading />}>
          <EvidenceFormDrawer key={sessionKey} access={access} onClose={() => setOpen(false)} />
        </Suspense>
      )}
    </>
  );
}
