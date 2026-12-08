import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import {
  Actions,
  DividerRows,
  Facts,
  ItemLines,
  MachineText,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { WrittenText } from "../ui/WrittenText";
import {
  ANNEX_A_DOMAIN_LABELS,
  IMPLEMENTATION_STATUS_LABELS,
  implementationStatusLabel,
  MAX_LINKED_CONTROLS,
  RATIONALE_MAX,
  sameIdSet,
} from "./labels";
import { workspaceControlsCatalogQuery } from "./queries";
import {
  Iso27001ApiError,
  updateIso27001SoaDraft,
  type ImplementationStatus,
  type Iso27001SoaDetail,
  type Iso27001SoaEntry,
  type Iso27001SoaHeader,
} from "./transport";

const APPLICABILITY_OPTIONS = [
  { value: "applicable", label: "Applicable" },
  { value: "excluded", label: "Excluded" },
];

const IMPLEMENTATION_OPTIONS = [
  { value: "", label: "Not set" },
  { value: "not_implemented", label: IMPLEMENTATION_STATUS_LABELS.not_implemented },
  { value: "in_progress", label: IMPLEMENTATION_STATUS_LABELS.in_progress },
  { value: "implemented", label: IMPLEMENTATION_STATUS_LABELS.implemented },
];

function domainLabel(domain: string): string {
  return domain === "A.5" || domain === "A.6" || domain === "A.7" || domain === "A.8"
    ? ANNEX_A_DOMAIN_LABELS[domain]
    : domain;
}

export default function SoaEntryDrawer({
  access,
  version,
  entry,
  canManage,
  onSaved,
  onReload,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  version: Iso27001SoaHeader;
  entry: Iso27001SoaEntry;
  canManage: boolean;
  onSaved: (detail: Iso27001SoaDetail, message: string) => void;
  onReload: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const isEditable = version.status === "draft" && canManage;

  if (!isEditable) {
    return (
      <InfoDrawer
        isOpen
        onClose={onClose}
        title={`${entry.annexACode} — ${entry.annexATitle}`}
        subtitle={`Version ${version.versionNumber} · ${version.status === "approved" ? "Approved (immutable)" : "Draft"}`}
      >
        <PeekBlock title="Control applicability">
          <Facts placement="stack">
            <MetadataListItem label="Annex A code">
              <MachineText>{entry.annexACode}</MachineText>
            </MetadataListItem>
            <MetadataListItem label="Domain">{domainLabel(entry.domain)}</MetadataListItem>
            <MetadataListItem label="Applicability">
              <Text>{entry.applicable ? "Applicable" : "Excluded"}</Text>
            </MetadataListItem>
            <MetadataListItem label="Implementation status">
              <Text>{implementationStatusLabel(entry.implementationStatus)}</Text>
            </MetadataListItem>
          </Facts>
        </PeekBlock>

        <PeekBlock title="Justification">
          {entry.justification ? (
            <WrittenText>{entry.justification}</WrittenText>
          ) : (
            <Text color="secondary">No justification recorded.</Text>
          )}
        </PeekBlock>

        <PeekBlock title="Linked workspace controls">
          {entry.linkedControls.length > 0 ? (
            <DividerRows aria-label="Linked workspace controls">
              {entry.linkedControls.map((ctrl) => (
                <ItemLines
                  key={ctrl.controlId}
                  lead={(
                    <Link href={controlHref(ctrl.controlId, ctrl.controlRevision)} hasUnderline>
                      {ctrl.controlTitle}
                    </Link>
                  )}
                  supporting={`Revision ${ctrl.controlRevision}`}
                />
              ))}
            </DividerRows>
          ) : (
            <Text color="secondary">No workspace controls linked to this Annex A entry.</Text>
          )}
        </PeekBlock>
      </InfoDrawer>
    );
  }

  return (
    <DraftEntryFormDrawer
      access={access}
      version={version}
      entry={entry}
      onSaved={onSaved}
      onReload={onReload}
      onClose={onClose}
      onAccessChange={onAccessChange}
    />
  );
}

function DraftEntryFormDrawer({
  access,
  version,
  entry,
  onSaved,
  onReload,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  version: Iso27001SoaHeader;
  entry: Iso27001SoaEntry;
  onSaved: (detail: Iso27001SoaDetail, message: string) => void;
  onReload: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const initialRef = useRef({
    applicable: entry.applicable,
    justification: entry.justification ?? "",
    implementationStatus: (entry.implementationStatus ?? "") as ImplementationStatus | "",
    linkedControlIds: entry.linkedControls.map((ctrl) => ctrl.controlId),
    clearSuggestedExclusion: false,
  });

  const [applicable, setApplicable] = useState(initialRef.current.applicable);
  const [justification, setJustification] = useState(initialRef.current.justification);
  const [implementationStatus, setImplementationStatus] = useState<ImplementationStatus | "">(
    initialRef.current.implementationStatus,
  );
  const [linkedControlIds, setLinkedControlIds] = useState<string[]>(initialRef.current.linkedControlIds);
  const [clearSuggestedExclusion, setClearSuggestedExclusion] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [revisionConflict, setRevisionConflict] = useState(false);

  const controlsQuery = useQuery(workspaceControlsCatalogQuery(access, true));

  const controlOptions = useMemo(() => {
    const byId = new Map<string, string>();
    for (const linked of entry.linkedControls) {
      byId.set(linked.controlId, linked.controlTitle);
    }
    for (const control of controlsQuery.data ?? []) {
      byId.set(control.id, control.title);
    }
    return [...byId.entries()].map(([value, label]) => ({ value, label }));
  }, [controlsQuery.data, entry.linkedControls]);

  const trimmedJustification = justification.trim();
  const justificationMissing = !applicable && trimmedJustification.length === 0;
  const justificationTooLong = trimmedJustification.length > RATIONALE_MAX;
  const tooManyControls = linkedControlIds.length > MAX_LINKED_CONTROLS;

  const isDirty = applicable !== initialRef.current.applicable
    || justification !== initialRef.current.justification
    || implementationStatus !== initialRef.current.implementationStatus
    || clearSuggestedExclusion !== initialRef.current.clearSuggestedExclusion
    || !sameIdSet(linkedControlIds, initialRef.current.linkedControlIds);

  function handleConfirmSuggestedExclusion() {
    if (!entry.suggestedExclusion) return;
    setApplicable(false);
    setJustification(entry.suggestedExclusion.rationale);
    setClearSuggestedExclusion(true);
    setError("");
    setRevisionConflict(false);
  }

  function handleDismissSuggestion() {
    setApplicable(true);
    setClearSuggestedExclusion(true);
    setError("");
    setRevisionConflict(false);
  }

  async function handleSubmit() {
    setSubmitted(true);
    if (justificationMissing || justificationTooLong || tooManyControls || busy) return;
    setBusy(true);
    setError("");
    setRevisionConflict(false);
    const controller = new AbortController();
    try {
      const updated = await updateIso27001SoaDraft(
        access,
        version.id,
        version.revision,
        {
          entries: [
            {
              annexACode: entry.annexACode,
              applicable,
              justification: trimmedJustification.length > 0 ? trimmedJustification : null,
              implementationStatus: implementationStatus === "" ? null : implementationStatus,
              linkedControlIds,
              clearSuggestedExclusion: clearSuggestedExclusion || !applicable,
            },
          ],
        },
        controller.signal,
      );
      onSaved(updated, `${entry.annexACode} updated in draft v${updated.version.versionNumber}.`);
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof Iso27001ApiError) {
        if (failure.code === "revision_changed") {
          setRevisionConflict(true);
          setError("This Statement of Applicability draft changed since you opened it. Reload the draft before saving again.");
          return;
        }
        if (failure.code === "iso27001_soa_not_draft") {
          setError("This Statement of Applicability version has already been approved and cannot be edited.");
          return;
        }
      }
      setError("Could not save this Statement of Applicability entry. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const suggestion = entry.suggestedExclusion && !clearSuggestedExclusion ? entry.suggestedExclusion : null;

  return (
    <FormDrawer
      title={`${entry.annexACode} — ${entry.annexATitle}`}
      subtitle={`Draft v${version.versionNumber} · Revision ${version.revision}`}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Save entry"
      isSubmitting={busy}
      isDirty={isDirty}
      error={revisionConflict ? undefined : error || undefined}
      disabledReason={
        justificationTooLong
          ? `Keep the justification within ${RATIONALE_MAX} characters.`
          : tooManyControls
            ? `Link at most ${MAX_LINKED_CONTROLS} workspace controls.`
            : undefined
      }
    >
      {revisionConflict && (
        <Banner
          status="error"
          role="alert"
          title="Draft changed since you opened it"
          description={error}
          endContent={(
            <Button
              label="Reload draft"
              variant="secondary"
              onClick={() => {
                onReload();
                onClose();
              }}
            />
          )}
        />
      )}

      <Facts placement="stack">
        <MetadataListItem label="Annex A code">
          <MachineText>{entry.annexACode}</MachineText>
        </MetadataListItem>
        <MetadataListItem label="Domain">{domainLabel(entry.domain)}</MetadataListItem>
        <MetadataListItem label="Current linked controls">
          <Text hasTabularNumbers>{entry.linkedControls.length}</Text>
        </MetadataListItem>
      </Facts>

      {suggestion && (
        <PeekBlock title="Suggested exclusion for review">
          <Banner
            status="warning"
            title="Currently applicable — nothing is excluded until you confirm"
            description={`Starter control ${suggestion.starterControlId} suggests excluding this Annex A control for a cloud-native organisation.`}
          />
          <Facts placement="stack">
            <MetadataListItem label="Suggested rationale">
              <WrittenText>{suggestion.rationale}</WrittenText>
            </MetadataListItem>
            <MetadataListItem label="When this flips back to applicable">
              <WrittenText>{suggestion.flipTrigger}</WrittenText>
            </MetadataListItem>
          </Facts>
          <Actions>
            <Button
              label="Confirm exclusion"
              variant="secondary"
              isDisabled={busy}
              onClick={handleConfirmSuggestedExclusion}
            />
            <Button
              label="Keep applicable (dismiss suggestion)"
              variant="ghost"
              isDisabled={busy}
              onClick={handleDismissSuggestion}
            />
          </Actions>
        </PeekBlock>
      )}

      <Selector
        label="Applicability"
        description="Excluded controls require a written justification before this Statement of Applicability can be approved."
        options={APPLICABILITY_OPTIONS}
        value={applicable ? "applicable" : "excluded"}
        onChange={(value) => {
          if (value === "applicable") setApplicable(true);
          else if (value === "excluded") setApplicable(false);
          setError("");
        }}
        isDisabled={busy}
      />

      <TextArea
        label="Justification"
        description={applicable
          ? "Optional rationale for why this Annex A control is included."
          : "Required explanation for excluding this Annex A control (up to 1,000 characters)."}
        value={justification}
        onChange={(value) => {
          setJustification(value);
          setError("");
        }}
        rows={4}
        maxLength={RATIONALE_MAX}
        isOptional={applicable}
        isDisabled={busy}
        status={
          (submitted && justificationMissing)
            ? { type: "error", message: "Provide a justification when excluding an Annex A control." }
            : justificationTooLong
              ? { type: "error", message: `Keep the justification within ${RATIONALE_MAX} characters.` }
              : undefined
        }
      />

      <Selector
        label="Implementation status"
        options={IMPLEMENTATION_OPTIONS}
        value={implementationStatus}
        onChange={(value) => {
          if (value === "" || value === "not_implemented" || value === "in_progress" || value === "implemented") {
            setImplementationStatus(value);
          }
          setError("");
        }}
        isOptional
        isDisabled={busy}
      />

      <MultiSelector
        label="Linked workspace controls"
        description="Workspace controls implementing this Annex A control."
        placeholder={controlsQuery.isLoading ? "Loading controls" : "Choose controls"}
        options={controlOptions}
        value={linkedControlIds}
        onChange={(next) => {
          setLinkedControlIds(next);
          setError("");
        }}
        isOptional
        isLoading={controlsQuery.isLoading}
        isDisabled={busy}
        status={tooManyControls ? { type: "error", message: `Select at most ${MAX_LINKED_CONTROLS} controls.` } : undefined}
      />

      {entry.linkedControls.length > 0 && (
        <PeekBlock title="Open linked controls">
          <DividerRows aria-label="Open linked controls">
            {entry.linkedControls.map((ctrl) => (
              <ItemLines
                key={ctrl.controlId}
                lead={(
                  <Link href={controlHref(ctrl.controlId, ctrl.controlRevision)} hasUnderline>
                    {ctrl.controlTitle}
                  </Link>
                )}
                supporting={
                  ctrl.evidenceDefined === false
                    ? `Revision ${ctrl.controlRevision} · Evidence not defined`
                    : `Revision ${ctrl.controlRevision}`
                }
              />
            ))}
          </DividerRows>
        </PeekBlock>
      )}
    </FormDrawer>
  );
}
