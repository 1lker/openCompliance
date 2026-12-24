import { formatCount } from "../../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblem, type FieldProblems } from "../../ui/feedback";
import { documentName } from "../../shared/documentName";
import { hasSavedChanges, mergeSavedChanges, RecordChangedError, type SavedChange, type SavedField } from "../../shared/savedChanges";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { FormSection } from "../../ui/forms/FormSection";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence, useOverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PersonPicker } from "../../ui/pickers/PersonPicker";
import { useIncidentCacheSync } from "../queries";
import { updateIncident } from "../transport";
import type { IncidentDetail } from "../types";
import { focusFirstInvalid, MAX_LINKED_SELECTIONS, refusesOwner, saveOverIncident, useIncidentWrite, withProblems } from "./formHelpers";
import {
  AffectedSystemsField,
  LinkedControlsField,
  LinkedDocumentsField,
  LinkedRisksField,
  sameLinkedIds,
  type LinkedOption,
} from "./LinkedRecordsField";
import { linkedValue, personValue } from "./savedValues";
import { ownerRefusedLabel } from "../../ui/Person";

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

const LINKS_FIELDS: readonly (keyof LinksSnapshot)[] = [
  "ownerMemberId", "affectedSystems", "linkedControls", "linkedRisks", "linkedDocuments",
];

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
      label: documentName(item.title),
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
  incident: current,
  onClose,
  onSaved,
  onAccessChange,
}: IncidentLinksDrawerProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const { isOpen: effectiveOpen } = useOverlayPresence(isOpen);
  // The incident as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [incident, setIncident] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [opened, setOpened] = useState<LinksSnapshot>(() => snapshotFromIncident(incident));
  const [draft, setDraft] = useState<LinksSnapshot>(opened);
  const [problems, setProblems] = useState<FieldProblems<LinksField>>({});
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  const latestIncidentRef = useRef(current);
  latestIncidentRef.current = current;

  useEffect(() => {
    if (!effectiveOpen) return;
    const next = snapshotFromIncident(latestIncidentRef.current);
    setIncident(latestIncidentRef.current);
    setSavedChanges([]);
    setOpened(next);
    setDraft(next);
    setProblems({});
    write.clearError();
  }, [effectiveOpen, current.id]);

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
    setProblems((current) => clearFieldProblem(current, field));
  }

  function validate(): FieldProblem<LinksField>[] {
    const found: FieldProblem<LinksField>[] = [];
    if (!draft.ownerMemberId.trim()) {
      found.push({ field: "owner", message: t("chooseAnActiveIncidentOwnerBeforeSaving") });
    }
    if (draft.affectedSystems.length > MAX_LINKED_SELECTIONS) {
      found.push({ field: "affectedSystems", message: t("selectAtMostScopeEntries", { limit: formatCount(MAX_LINKED_SELECTIONS) }) });
    }
    if (draft.linkedControls.length > MAX_LINKED_SELECTIONS) {
      found.push({ field: "linkedControls", message: t("selectAtMostControls", { limit: formatCount(MAX_LINKED_SELECTIONS) }) });
    }
    if (draft.linkedRisks.length > MAX_LINKED_SELECTIONS) {
      found.push({ field: "linkedRisks", message: t("selectAtMostRisks", { limit: formatCount(MAX_LINKED_SELECTIONS) }) });
    }
    if (draft.linkedDocuments.length > MAX_LINKED_SELECTIONS) {
      found.push({ field: "linkedDocuments", message: t("selectAtMostEvidenceDocuments", { limit: formatCount(MAX_LINKED_SELECTIONS) }) });
    }
    return found;
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: IncidentDetail) {
    const next = snapshotFromIncident(saved);
    const fields: SavedField<LinksSnapshot>[] = [
      { key: "ownerMemberId", label: t("owner"), show: (values) => personValue(values.ownerMemberId, saved.owner) },
      { key: "affectedSystems", label: t("affectedSystems"), show: (values) => linkedValue(values.affectedSystems) },
      { key: "linkedControls", label: t("linkedControls"), show: (values) => linkedValue(values.linkedControls) },
      { key: "linkedRisks", label: t("linkedRisks"), show: (values) => linkedValue(values.linkedRisks) },
      { key: "linkedDocuments", label: t("linkedEvidenceDocuments"), show: (values) => linkedValue(values.linkedDocuments) },
    ];
    const merged = mergeSavedChanges(opened, next, draft, fields);
    syncSavedIncident(saved);
    setIncident(saved);
    setOpened(next);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  function submit() {
    if (write.busy) return;
    const nextProblems = withProblems({}, ...validate());
    setProblems(nextProblems);
    setSavedChanges([]);
    if (hasFieldProblems(nextProblems)) {
      setFocusCount((count) => count + 1);
      return;
    }

    void write.run(
      (requestId, signal) => saveOverIncident(access, incident, (read) => updateIncident(
        access,
        read.id,
        requestId,
        {
          expectedUpdatedAt: read.updatedAt,
          title: read.title,
          description: read.description,
          kind: read.kind,
          isExercise: read.isExercise,
          severity: read.severity,
          detectedAt: read.detectedAt,
          reportedAt: read.reportedAt,
          ownerMemberId: draft.ownerMemberId,
          reporterMemberId: read.reporterMemberId,
          csfFunction: read.csfFunction,
          affectedSystemIds: draft.affectedSystems.map((item) => item.id),
          linkedControlIds: draft.linkedControls.map((item) => item.id),
          linkedRiskIds: draft.linkedRisks.map((item) => item.id),
          linkedDocumentIds: draft.linkedDocuments.map((item) => item.id),
        },
        signal,
      ), (saved) => hasSavedChanges(opened, snapshotFromIncident(saved), LINKS_FIELDS), signal),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, t("linkedRecordsUpdated"));
      },
      undefined,
      (failure) => {
        if (refusesOwner(failure)) {
          // An owner who left while the drawer was open: the picker, with the message, has to show.
          setIncident((current) => (
            current.ownerMemberId === draft.ownerMemberId ? { ...current, ownerActive: false } : current
          ));
          setProblems((current) => withProblems(current, { field: "owner", message: ownerRefusedLabel() }));
          setFocusCount((count) => count + 1);
          return true;
        }
        if (!(failure instanceof RecordChangedError)) return false;
        showSavedChanges(failure.saved);
        return true;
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
      {savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges} lastChange={{ by: incident.updatedBy }} />
      )}
      {!incident.ownerActive && (
        <FormSection title={t("sectionOwnership")}>
        <PersonPicker
          access={access}
          role="operator"
          label={t("owner")}
          description={t("theCurrentOwnerLeftTheWorkspaceChoose")}
          value={draft.ownerMemberId}
          onChange={(value) => { setDraft((current) => ({ ...current, ownerMemberId: value })); clearField("owner"); }}
          onAuthFailure={onAccessChange}
          isRequired
          isDisabled={write.busy}
          knownPeople={[incident.owner]}
          status={fieldStatus(problems, "owner")}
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
        error={problems.affectedSystems}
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
        error={problems.linkedControls}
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
        error={problems.linkedRisks}
      />

      <LinkedDocumentsField
        selected={draft.linkedDocuments}
        onChange={(linkedDocuments) => {
          setDraft((current) => ({ ...current, linkedDocuments }));
          clearField("linkedDocuments");
        }}
        onAccessChange={onAccessChange}
        isDisabled={write.busy}
        error={problems.linkedDocuments}
      />
      </FormSection>
    </FormDrawer>
  );
}
