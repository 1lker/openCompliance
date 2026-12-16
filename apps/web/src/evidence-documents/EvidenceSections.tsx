import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import { hrefForViewSearch } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { Actions, AreaNav, ViewTabs, type AreaNavItem } from "../ui/layout";
import { views } from "../workspace-nav";
import { EvidenceFormAction } from "../evidence-forms/EvidenceFormAction";
import { exceptionsSearch } from "../check-exceptions/readinessRoute";
import { requestsSearch } from "../evidence-register/route";
import { reachesSection } from "../workspace-session/capabilities";
import { documentsSearch } from "./route";
import { requestDocumentUpload, useDocumentUploadAvailable } from "./uploadRequests";

/**
 * Area links between check results, private documents, the evidence requests and the check exceptions inside
 * Evidence. The Requests and Exceptions links show only to a member whose capabilities reach their reads. With `end`, the row is the
 * list's tabs row: the section's quiet filters sit at its right end, and without `showSections` they stand alone.
 */
export function EvidenceSections({
  current,
  hasDivider = true,
  end,
  showSections = true,
}: {
  current: "checks" | "documents" | "requests" | "exceptions";
  hasDivider?: boolean;
  /** The current section's filters, at the right end of the same row. */
  end?: ReactNode;
  /** False for a member who reads only checks: the row holds `end` and no section links. */
  showSections?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { access } = useWorkspaceRoute();
  const items: AreaNavItem[] = [
    { id: "checks", label: t("evidence.checks"), href: views.evidence.href },
    { id: "documents", label: t("evidence.documents"), href: hrefForViewSearch(documentsSearch) },
  ];
  if (access && reachesSection(access, "evidenceRegister")) {
    items.push({ id: "requests", label: t("evidence.requests"), href: hrefForViewSearch(requestsSearch) });
  }
  if (access && reachesSection(access, "exceptionReadiness")) {
    items.push({ id: "exceptions", label: t("evidence.exceptions"), href: hrefForViewSearch(exceptionsSearch) });
  }
  if (end !== undefined) {
    return (
      <ViewTabs label={t("evidence.evidenceSections")} tabs={showSections ? items : []} currentId={current} end={end} />
    );
  }
  return (
    <AreaNav
      label={t("evidence.evidenceSections")}
      currentId={current}
      hasDivider={hasDivider}
      items={items}
    />
  );
}

/**
 * Opens the upload drawer: the documents view's primary action (DESIGN.md 4.6). The checks section has no upload
 * action. It is not drawn once the documents view has found that storage is not set up, or while a document link
 * reads as unavailable.
 */
export function UploadDocumentAction() {
  const { t } = useTranslation("evidence-connectors");
  if (!useDocumentUploadAvailable()) return null;
  return (
    <Actions stretchBelow="narrow">
      <EvidenceFormAction />
      <Button label={t("evidence.uploadDocument")} variant="primary" onClick={requestDocumentUpload} />
    </Actions>
  );
}
