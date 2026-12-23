import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { controlHref } from "../controls/links";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, SHORT_REASON_MAX } from "../shared/limits";
import type { SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import {
  Actions,
  DividerRows,
  Facts,
  ItemLines,
  RequirementCode,
} from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { rereadFailure, useNewerRecord } from "../ui/forms/useNewerRecord";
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
import { iso27001IsmsKeys, workspaceControlsCatalogQuery } from "./queries";
import {
  readIso27001SoaVersion,
  updateIso27001SoaDraft,
  type ImplementationStatus,
  type Iso27001SoaDetail,
  type Iso27001SoaEntry,
  type Iso27001SoaHeader,
} from "./transport";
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
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  version: Iso27001SoaHeader;
  entry: Iso27001SoaEntry;
  canManage: boolean;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSaved: (detail: Iso27001SoaDetail, message: string) => void;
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
      onClose={onClose}
      onAccessChange={onAccessChange}
    />
  );
}

/** The form's fields as the entry has them. */
function entryValues(entry: Iso27001SoaEntry) {
  return {
    applicable: entry.applicable,
    justification: entry.justification ?? "",
    implementationStatus: (entry.implementationStatus ?? "") as ImplementationStatus | "",
    linkedControlIds: entry.linkedControls.map((ctrl) => ctrl.controlId),
  };
}
type EntryValues = ReturnType<typeof entryValues>;

function DraftEntryFormDrawer({
  access,
  version,
  entry,
  returnFocusFallbackRef,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  version: Iso27001SoaHeader;
  entry: Iso27001SoaEntry;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSaved: (detail: Iso27001SoaDetail, message: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // Pin the opened draft version and entry on mount so TanStack Query background/focus refetches
  // never bump expectedRevision behind the operator's back or overwrite what they are typing,
  // while keeping SoaEntryDrawer's key free of revision so onSaved's unwindPeek never remounts.
  const [opened, setOpened] = useState(() => ({ version, entry }));
  const openedVersion = opened.version;
  const openedEntry = opened.entry;
  const initial = entryValues(openedEntry);

  const [applicable, setApplicable] = useState(initial.applicable);
  const [justification, setJustification] = useState(initial.justification);
  const [implementationStatus, setImplementationStatus] = useState<ImplementationStatus | "">(
    initial.implementationStatus,
  );
  const [linkedControlIds, setLinkedControlIds] = useState<string[]>(initial.linkedControlIds);
  const [clearSuggestedExclusion, setClearSuggestedExclusion] = useState(false);
  const [pendingFocus, setPendingFocus] = useState<"justification" | "applicability" | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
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

  const queryClient = useQueryClient();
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

  const isDirty = applicable !== initial.applicable
    || justification !== initial.justification
    || implementationStatus !== initial.implementationStatus
    || clearSuggestedExclusion
    || !sameIdSet(linkedControlIds, initial.linkedControlIds);

  function handleConfirmSuggestedExclusion() {
    if (!openedEntry.suggestedExclusion) return;
    setApplicable(false);
    setClearSuggestedExclusion(true);
    setError("");
    setPendingFocus("justification");
  }

  function handleDismissSuggestion() {
    setApplicable(true);
    setClearSuggestedExclusion(true);
    setError("");
    setPendingFocus("applicability");
  }

  const changedFields: SavedField<EntryValues>[] = [
    { key: "applicable", label: t("applicability"), show: (shown) => (shown.applicable ? t("applicableStatus") : t("excludedStatus")) },
    { key: "justification", label: t("justification"), show: (shown) => shown.justification || t("notSet") },
    {
      key: "implementationStatus", label: t("implementationStatus"),
      show: (shown) => (shown.implementationStatus ? IMPLEMENTATION_STATUS_LABELS[shown.implementationStatus] : t("notSet")),
    },
    {
      key: "linkedControlIds", label: t("linkedWorkspaceControls"),
      show: (shown) => (shown.linkedControlIds.length > 0
        ? new Intl.ListFormat(i18n.language).format(shown.linkedControlIds.map((id) => controlOptions.find((option) => option.value === id)?.label ?? id))
        : t("notSet")),
    },
  ];
  const newer = useNewerRecord<EntryValues>({
    record: openedVersion,
    valuesOf: () => initial,
    draft: { applicable, justification, implementationStatus, linkedControlIds },
    fields: changedFields,
    apply: (merged) => {
      setApplicable(merged.applicable);
      setJustification(merged.justification);
      setImplementationStatus(merged.implementationStatus);
      setLinkedControlIds(merged.linkedControlIds);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: () => void handleSubmit(),
  });

  async function handleSubmit() {
    setSubmitted(true);
    if (justificationMissing || justificationTooLong || tooManyControls || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    newer.onSave();
    setBusy(true);
    setError("");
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
        // The whole draft has one revision, so a colleague's change to another control also ends up here.
        const latest = await readIso27001SoaVersion(access, openedVersion.id, withRequestTimeout(controller.signal)).catch(rereadFailure(onAccessChange));
        if (controller.signal.aborted || latest === null) return;
        if (latest) queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, latest.version.id), latest);
        const latestEntry = latest?.entries.find((candidate) => candidate.annexACode === openedEntry.annexACode);
        if (latest && latest.version.status !== "draft") setError(t("thisStatementOfApplicabilityVersionHasAlready"));
        else if (latest && latestEntry && latest.version.revision > openedVersion.revision) setOpened({ version: latest.version, entry: latestEntry });
        else setError(t("couldNotSaveThisStatementOfApplicability"));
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
      error={error || undefined}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}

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
