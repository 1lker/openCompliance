import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, SHORT_REASON_MAX } from "../shared/limits";
import {
  Actions,
  DividerRows,
  Facts,
  ItemLines,
  RequirementCode,
} from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { WrittenText } from "../ui/WrittenText";
import {
  ANNEX_A_DOMAIN_LABELS,
  IMPLEMENTATION_STATUS_LABELS,
  implementationStatusLabel,
  sameIdSet,
} from "./labels";
import { workspaceControlsCatalogQuery } from "./queries";
import {
  updateIso27001SoaDraft,
  type ImplementationStatus,
  type Iso27001SoaDetail,
  type Iso27001SoaEntry,
  type Iso27001SoaHeader,
} from "./transport";
import { Notice } from "../ui/states";
import { TextLink } from "../ui/layout/TextLink";

const APPLICABILITY_OPTIONS = [
  { value: "applicable", get label() { return translate("applicableStatus"); } },
  { value: "excluded", get label() { return translate("excludedStatus"); } },
];

const IMPLEMENTATION_OPTIONS = [
  { value: "", get label() { return translate("notSet"); } },
  { value: "not_implemented", get label() { return IMPLEMENTATION_STATUS_LABELS.not_implemented; } },
  { value: "in_progress", get label() { return IMPLEMENTATION_STATUS_LABELS.in_progress; } },
  { value: "implemented", get label() { return IMPLEMENTATION_STATUS_LABELS.implemented; } },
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
  returnFocusFallbackRef,
  onSaved,
  onReload,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  version: Iso27001SoaHeader;
  entry: Iso27001SoaEntry;
  canManage: boolean;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSaved: (detail: Iso27001SoaDetail, message: string) => void;
  onReload: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [openedDraft] = useState(() => version.status === "draft");
  const isEditable = openedDraft && canManage;
  const opensControls = !lacksViewCapability(access, "controls");

  if (!isEditable) {
    return (
      <InfoDrawer
        isOpen
        onClose={onClose}
        returnFocusFallbackRef={returnFocusFallbackRef}
        title={`${entry.annexACode} — ${entry.annexATitle}`}
        subtitle={t("versionWithStatus", { versionNumber: formatCount(version.versionNumber), value: version.status === "approved" ? t("approvedImmutable") : t("draft") })}
      >
        <PeekBlock title={t("controlApplicability")}>
          <Facts placement="stack">
            <MetadataListItem label={t("annexACode")}>
              <Text><RequirementCode>{entry.annexACode}</RequirementCode></Text>
            </MetadataListItem>
            <MetadataListItem label={t("domain")}>{domainLabel(entry.domain)}</MetadataListItem>
            <MetadataListItem label={t("applicability")}>
              <Text>{entry.applicable ? t("applicableStatus") : t("excludedStatus")}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("implementationStatus")}>
              <Text>{implementationStatusLabel(entry.implementationStatus)}</Text>
            </MetadataListItem>
          </Facts>
        </PeekBlock>

        <PeekBlock title={t("justification")}>
          {entry.justification ? (
            <WrittenText>{entry.justification}</WrittenText>
          ) : (
            <Text color="secondary">{t("noJustificationRecorded")}</Text>
          )}
        </PeekBlock>

        <PeekBlock title={t("linkedWorkspaceControls")}>
          {entry.linkedControls.length > 0 ? (
            <DividerRows aria-label={t("linkedWorkspaceControls")}>
              {entry.linkedControls.map((ctrl) => (
                <ItemLines
                  key={ctrl.controlId}
                  lead={opensControls ? (
                    <TextLink href={controlHref(ctrl.controlId, ctrl.controlRevision)}>
                      {ctrl.controlTitle}
                    </TextLink>
                  ) : ctrl.controlTitle}
                  supporting={t("linkedControlRevision", { controlRevision: formatCount(ctrl.controlRevision) })}
                />
              ))}
            </DividerRows>
          ) : (
            <Text color="secondary">{t("noWorkspaceControlsLinkedToThisAnnex")}</Text>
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
      returnFocusFallbackRef={returnFocusFallbackRef}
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
  returnFocusFallbackRef,
  onSaved,
  onReload,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  version: Iso27001SoaHeader;
  entry: Iso27001SoaEntry;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSaved: (detail: Iso27001SoaDetail, message: string) => void;
  onReload: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // Pin the opened draft version and entry on mount so TanStack Query background/focus refetches
  // never bump expectedRevision behind the operator's back or overwrite what they are typing,
  // while keeping SoaEntryDrawer's key free of revision so onSaved's unwindPeek never remounts.
  const [opened] = useState(() => ({ version, entry }));
  const openedVersion = opened.version;
  const openedEntry = opened.entry;

  const initialRef = useRef({
    applicable: openedEntry.applicable,
    justification: openedEntry.justification ?? "",
    implementationStatus: (openedEntry.implementationStatus ?? "") as ImplementationStatus | "",
    linkedControlIds: openedEntry.linkedControls.map((ctrl) => ctrl.controlId),
    clearSuggestedExclusion: false,
  });

  const [applicable, setApplicable] = useState(initialRef.current.applicable);
  const [justification, setJustification] = useState(initialRef.current.justification);
  const [implementationStatus, setImplementationStatus] = useState<ImplementationStatus | "">(
    initialRef.current.implementationStatus,
  );
  const [linkedControlIds, setLinkedControlIds] = useState<string[]>(initialRef.current.linkedControlIds);
  const [clearSuggestedExclusion, setClearSuggestedExclusion] = useState(false);
  const [pendingFocus, setPendingFocus] = useState<"justification" | "applicability" | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [revisionConflict, setRevisionConflict] = useState(false);
  const formRef = useRef<HTMLFormElement | null>(null);
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  useEffect(() => {
    if (!pendingFocus) return;
    const target = pendingFocus === "justification"
      ? formRef.current?.querySelector<HTMLTextAreaElement>("textarea")
      : formRef.current?.querySelector<HTMLElement>('[role="combobox"], [aria-haspopup="listbox"]');
    target?.focus();
    setPendingFocus(null);
  }, [pendingFocus]);

  const controlsQuery = useQuery(workspaceControlsCatalogQuery(access, true));

  const controlOptions = useMemo(() => {
    const byId = new Map<string, string>();
    for (const linked of openedEntry.linkedControls) {
      byId.set(linked.controlId, linked.controlTitle);
    }
    for (const control of controlsQuery.data ?? []) {
      byId.set(control.id, control.title);
    }
    return [...byId.entries()].map(([value, label]) => ({ value, label }));
  }, [controlsQuery.data, openedEntry.linkedControls]);

  const trimmedJustification = trimProgramText(justification);
  const justificationMissing = !applicable && trimmedJustification.length === 0;
  const justificationTooLong = codePointLength(trimmedJustification) > SHORT_REASON_MAX;
  const tooManyControls = linkedControlIds.length > LINKED_ITEMS_MAX;

  const isDirty = applicable !== initialRef.current.applicable
    || justification !== initialRef.current.justification
    || implementationStatus !== initialRef.current.implementationStatus
    || clearSuggestedExclusion !== initialRef.current.clearSuggestedExclusion
    || !sameIdSet(linkedControlIds, initialRef.current.linkedControlIds);

  function handleConfirmSuggestedExclusion() {
    if (!openedEntry.suggestedExclusion) return;
    setApplicable(false);
    setClearSuggestedExclusion(true);
    setError("");
    setRevisionConflict(false);
    setPendingFocus("justification");
  }

  function handleDismissSuggestion() {
    setApplicable(true);
    setClearSuggestedExclusion(true);
    setError("");
    setRevisionConflict(false);
    setPendingFocus("applicability");
  }

  async function handleSubmit() {
    setSubmitted(true);
    if (justificationMissing || justificationTooLong || tooManyControls || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    setRevisionConflict(false);
    try {
      const updated = await updateIso27001SoaDraft(
        access,
        openedVersion.id,
        openedVersion.revision,
        {
          entries: [
            {
              annexACode: openedEntry.annexACode,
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
      if (controller.signal.aborted) return;
      onSaved(updated, t("updatedInDraftV", { annexACode: openedEntry.annexACode, versionNumber: formatCount(updated.version.versionNumber) }));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "revision_changed") {
        setRevisionConflict(true);
        setError(t("thisStatementOfApplicabilityDraftChangedSince"));
        return;
      }
      if (code === "iso27001_soa_not_draft") {
        setError(t("thisStatementOfApplicabilityVersionHasAlready"));
        return;
      }
      setError(t("couldNotSaveThisStatementOfApplicability"));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  const suggestion = openedEntry.suggestedExclusion && !clearSuggestedExclusion ? openedEntry.suggestedExclusion : null;

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={`${openedEntry.annexACode} — ${openedEntry.annexATitle}`}
      subtitle={t("draftVRevision", { versionNumber: formatCount(openedVersion.versionNumber), revision: formatCount(openedVersion.revision) })}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("saveEntry")}
      isSubmitting={busy}
      isDirty={isDirty}
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
      error={revisionConflict ? undefined : error || undefined}
      disabledReason={
        justificationTooLong
          ? t("keepTheJustificationWithinCharacters", { limit: formatCount(SHORT_REASON_MAX) })
          : tooManyControls
            ? t("linkAtMostWorkspaceControls", { limit: formatCount(LINKED_ITEMS_MAX) })
            : undefined
      }
    >
      {revisionConflict && (
        <Notice
          status="error"
          title={t("draftChangedSinceYouOpenedIt")}
          description={error}
          action={(
            <Button
              label={t("reloadDraft")}
              variant="secondary"
              onClick={() => {
                onReload();
                onClose();
              }}
            />
          )}
        />
      )}

      <FormSection title={t("controlLabel")}>
        <Facts placement="stack">
          <MetadataListItem label={t("annexACode")}>
            <Text><RequirementCode>{openedEntry.annexACode}</RequirementCode></Text>
          </MetadataListItem>
          <MetadataListItem label={t("domain")}>{domainLabel(openedEntry.domain)}</MetadataListItem>
          <MetadataListItem label={t("currentLinkedControls")}>
            <Text hasTabularNumbers>{formatCount(openedEntry.linkedControls.length)}</Text>
          </MetadataListItem>
        </Facts>
      </FormSection>

      {suggestion && (
        <FormSection title={t("suggestedExclusionForReview")}>
          <Banner
            status="warning"
            title={t("currentlyApplicableNothingIsExcludedUntilYou")}
            description={t("starterControlIsMarkedAsASuggested", { starterControlTitle: suggestion.starterControlTitle })}
          />
          <Actions stretchBelow="narrow">
            <Button
              label={t("confirmExclusion")}
              variant="secondary"
              isDisabled={busy}
              onClick={handleConfirmSuggestedExclusion}
            />
            <Button
              label={t("keepApplicableDismissSuggestion")}
              variant="secondary"
              isDisabled={busy}
              onClick={handleDismissSuggestion}
            />
          </Actions>
        </FormSection>
      )}

      <FormSection title={t("applicabilityAndControls")}>
        <Selector
          label={t("applicability")}
          labelTooltip={t("excludedControlsRequireAWrittenJustificationBefore")}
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
          label={t("justification")}
          labelTooltip={applicable
            ? t("optionalRationaleForWhyThisAnnexA")
            : t("requiredExplanationForExcludingThisAnnexA", { limit: formatCount(SHORT_REASON_MAX) })}
          value={justification}
          onChange={(value) => {
            setJustification(value);
            setError("");
          }}
          rows={4}
          maxLength={SHORT_REASON_MAX}
          isOptional={applicable}
          isDisabled={busy}
          status={
            (submitted && justificationMissing)
              ? { type: "error", message: t("provideAJustificationWhenExcludingAnAnnex") }
              : justificationTooLong
                ? { type: "error", message: t("keepTheJustificationWithinCharacters", { limit: formatCount(SHORT_REASON_MAX) }) }
                : undefined
          }
        />

        <Selector
          label={t("implementationStatus")}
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
          triggerDisplay="labels"
          label={t("linkedWorkspaceControls")}
          placeholder={controlsQuery.isLoading ? t("loadingControls") : t("chooseControls")}
          options={controlOptions}
          value={linkedControlIds}
          onChange={(next) => {
            setLinkedControlIds(next);
            setError("");
          }}
          isOptional
          isLoading={controlsQuery.isLoading}
          isDisabled={busy}
          status={tooManyControls ? { type: "error", message: t("selectAtMostControls", { limit: formatCount(LINKED_ITEMS_MAX) }) } : undefined}
        />
      </FormSection>

      {openedEntry.linkedControls.length > 0 && (
        <FormSection title={t("openLinkedControls")}>
          <DividerRows aria-label={t("openLinkedControls")}>
            {openedEntry.linkedControls.map((ctrl) => (
              <ItemLines
                key={ctrl.controlId}
                lead={(
                  <TextLink href={controlHref(ctrl.controlId, ctrl.controlRevision)}>
                    {ctrl.controlTitle}
                  </TextLink>
                )}
                supporting={
                  ctrl.evidenceDefined === false
                    ? t("revisionEvidenceNotDefined", { controlRevision: formatCount(ctrl.controlRevision) })
                    : t("linkedControlRevision", { controlRevision: formatCount(ctrl.controlRevision) })
                }
              />
            ))}
          </DividerRows>
        </FormSection>
      )}
    </FormDrawer>
  );
}
