import { formatCount } from "../../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FormSection } from "../../ui/forms/FormSection";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence, useOverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PersonPicker } from "../../ui/pickers/PersonPicker";
import { useIncidentCacheSync } from "../queries";
import { updateIncident } from "../transport";
import type { IncidentDetail } from "../types";
import { focusFirstInvalid, MAX_LINKED_SELECTIONS, useIncidentWrite } from "./formHelpers";
import {
  AffectedSystemsField,
  LinkedControlsField,
  LinkedDocumentsField,
  LinkedRisksField,
  sameLinkedIds,
  type LinkedOption,
} from "./LinkedRecordsField";

export interface IncidentLinksDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

type LinksField = "owner" | "affectedSystems" | "linkedControls" | "linkedRisks" | "linkedDocuments";

type LinksSnapshot = {
  ownerMemberId: string;
  affectedSystems: LinkedOption[];
  linkedControls: LinkedOption[];
  linkedRisks: LinkedOption[];
  linkedDocuments: LinkedOption[];
};

function snapshotFromIncident(incident: IncidentDetail): LinksSnapshot {
  return {
    ownerMemberId: incident.ownerActive ? incident.ownerMemberId : "",
    affectedSystems: incident.affectedSystems.map((item) => ({
      id: item.id,
      label: item.name,
      detail: item.kind,
    })),
    linkedControls: incident.linkedControls.map((item) => ({
      id: item.id,
      label: item.title,
    })),
    linkedRisks: incident.linkedRisks.map((item) => ({
      id: item.id,
      label: item.title,
    })),
    linkedDocuments: incident.linkedDocuments.map((item) => ({
      id: item.id,
      label: item.title,
      detail: item.classification,
    })),
  };
}

/**
 * Focused FormDrawer launched directly from the Details tab's "Affected systems and links" section
 * so operators can link systems, controls, risks, and evidence without scrolling through full edit.
 */
export function IncidentLinksDrawer(props: IncidentLinksDrawerProps) {
  const { presence } = useOverlayPresence();
  if (presence) {
    return <IncidentLinksDrawerBody {...props} />;
  }
  return (
    <OverlayPresence value={props.isOpen}>
      <IncidentLinksDrawerBody {...props} />
    </OverlayPresence>
  );
}

function IncidentLinksDrawerBody({
  access,
  isOpen,
  incident,
  onClose,
  onSaved,
  onAccessChange,
}: IncidentLinksDrawerProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const { isOpen: effectiveOpen } = useOverlayPresence(isOpen);
  const [opened, setOpened] = useState<LinksSnapshot>(() => snapshotFromIncident(incident));
  const [draft, setDraft] = useState<LinksSnapshot>(opened);
  const [problem, setProblem] = useState<FieldProblem<LinksField> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  const latestIncidentRef = useRef(incident);
  latestIncidentRef.current = incident;

  useEffect(() => {
    if (!effectiveOpen) return;
    const next = snapshotFromIncident(latestIncidentRef.current);
    setOpened(next);
    setDraft(next);
    setProblem(null);
    write.clearError();
  }, [effectiveOpen, incident.id]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const isDirty =
    draft.ownerMemberId !== opened.ownerMemberId
    || !sameLinkedIds(draft.affectedSystems, opened.affectedSystems)
    || !sameLinkedIds(draft.linkedControls, opened.linkedControls)
    || !sameLinkedIds(draft.linkedRisks, opened.linkedRisks)
    || !sameLinkedIds(draft.linkedDocuments, opened.linkedDocuments);

  function clearField(field: LinksField) {
    if (problem?.field === field) setProblem(null);
  }

  function validate(): FieldProblem<LinksField> | null {
    if (!draft.ownerMemberId.trim()) {
      return { field: "owner", message: t("chooseAnActiveIncidentOwnerBeforeSaving") };
    }
    if (draft.affectedSystems.length > MAX_LINKED_SELECTIONS) {
      return { field: "affectedSystems", message: t("selectAtMostScopeEntries", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    if (draft.linkedControls.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedControls", message: t("selectAtMostControls", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    if (draft.linkedRisks.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedRisks", message: t("selectAtMostRisks", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    if (draft.linkedDocuments.length > MAX_LINKED_SELECTIONS) {
      return { field: "linkedDocuments", message: t("selectAtMostEvidenceDocuments", { limit: formatCount(MAX_LINKED_SELECTIONS) }) };
    }
    return null;
  }

  function submit() {
    if (write.busy) return;
    const nextProblem = validate();
    setProblem(nextProblem);
    if (nextProblem) {
      setFocusCount((count) => count + 1);
      return;
    }

    void write.run(
      (requestId, signal) => updateIncident(
        access,
        incident.id,
        requestId,
        {
          title: incident.title,
          description: incident.description,
          kind: incident.kind,
          isExercise: incident.isExercise,
          severity: incident.severity,
          detectedAt: incident.detectedAt,
          reportedAt: incident.reportedAt,
          ownerMemberId: draft.ownerMemberId,
          reporterMemberId: incident.reporterMemberId,
          csfFunction: incident.csfFunction,
          affectedSystemIds: draft.affectedSystems.map((item) => item.id),
          linkedControlIds: draft.linkedControls.map((item) => item.id),
          linkedRiskIds: draft.linkedRisks.map((item) => item.id),
          linkedDocumentIds: draft.linkedDocuments.map((item) => item.id),
        },
        signal,
      ),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, t("linkedRecordsUpdated"));
      },
    );
  }

  const hasExistingLinks =
    incident.affectedSystems.length > 0
    || incident.linkedControls.length > 0
    || incident.linkedRisks.length > 0
    || incident.linkedDocuments.length > 0;

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={hasExistingLinks ? t("editLinkedRecords") : t("linkRecords")}
      subtitle={`${incident.reference} · ${incident.title}`}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("saveLinks")}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      {!incident.ownerActive && (
        <FormSection title={t("sectionOwnership")}>
        <PersonPicker
          access={access}
          role="operator"
          label={t("owner")}
          labelTooltip={t("theCurrentOwnerLeftTheWorkspaceChoose")}
          value={draft.ownerMemberId}
          onChange={(value) => { setDraft((current) => ({ ...current, ownerMemberId: value })); clearField("owner"); }}
          onAuthFailure={onAccessChange}
          isRequired
          isDisabled={write.busy}
          knownPeople={[incident.owner]}
          status={fieldStatus(problem, "owner")}
        />
        </FormSection>
      )}

      <FormSection title={t("scope")}>
      <AffectedSystemsField
        access={access}
        selected={draft.affectedSystems}
        onChange={(affectedSystems) => {
          setDraft((current) => ({ ...current, affectedSystems }));
          clearField("affectedSystems");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "affectedSystems" ? problem.message : undefined}
      />
      </FormSection>

      <FormSection title={t("linkedRecords")}>
      <LinkedControlsField
        access={access}
        selected={draft.linkedControls}
        onChange={(linkedControls) => {
          setDraft((current) => ({ ...current, linkedControls }));
          clearField("linkedControls");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "linkedControls" ? problem.message : undefined}
      />

      <LinkedRisksField
        access={access}
        selected={draft.linkedRisks}
        onChange={(linkedRisks) => {
          setDraft((current) => ({ ...current, linkedRisks }));
          clearField("linkedRisks");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "linkedRisks" ? problem.message : undefined}
      />

      <LinkedDocumentsField
        selected={draft.linkedDocuments}
        onChange={(linkedDocuments) => {
          setDraft((current) => ({ ...current, linkedDocuments }));
          clearField("linkedDocuments");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problem?.field === "linkedDocuments" ? problem.message : undefined}
      />
      </FormSection>
    </FormDrawer>
  );
}
