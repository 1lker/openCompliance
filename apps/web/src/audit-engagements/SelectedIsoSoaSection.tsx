import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState, type MutableRefObject, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ENGAGEMENT_RECORDS_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, DividerRows, Facts, InlineFacts, PageFailure, Region, RequirementCode, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { AuditLifecycleText } from "./AuditStatus";
import { WrittenText } from "../ui/WrittenText";
import { reviewerDisplayName } from "./helpers";
import { listApprovedIso27001SoaVersions } from "./iso27001Transport";
import {
  assuranceChoiceKeys,
  useEngagementIso27001Soa,
  useRemoveEngagementIso27001Soa,
  useSelectEngagementIso27001Soa,
} from "./queries";
import { ReviewerFeedbackActions } from "./ReviewerFeedbackForms";
import {
  EngagementApiError,
  type AuditFeedbackEvent,
  type Iso27001SoaEntry,
  type Iso27001SoaHeader,
} from "./types";
import { useMissingInput } from "../ui/forms/useMissingInput";

type DomainFilter = "all" | "A.5" | "A.6" | "A.7" | "A.8";

function implementationLabels(): Record<NonNullable<Iso27001SoaEntry["implementationStatus"]>, string> {
  return {
    implemented: translate("implemented"),
    in_progress: translate("inProgress"),
    not_implemented: translate("notImplemented"),
  };
}

function selectionErrorMessage(error: unknown, fallback: string): string {
  if (!(error instanceof EngagementApiError)) return fallback;
  switch (error.code) {
    case "iso27001_soa_not_approved":
      return translate("onlyAnApprovedISO27001StatementOfApplicabilityVersion2");
    case "audit_selection_limit":
      return translate("thisEngagementAlreadyHoldsTheMaximumOfLimitSelected", { limit: inlineCount(ENGAGEMENT_RECORDS_MAX) });
    case "engagement_completed":
    case "engagement_revoked":
      return translate("thisEngagementIsClosedSoItsSelectionsCannotBe");
    case "conflict":
      return translate("thisStatementOfApplicabilityAlreadyHasReviewerFeedbackAnd");
    default:
      return fallback;
  }
}

/**
 * Operator-only FormDrawer to attach or replace an approved ISO 27001 SoA version.
 * Mounted ONLY when the operator opens it; reviewers NEVER render this component or call `/api/iso-27001/soa-versions`.
 */
function SelectIsoSoaDrawer({
  access,
  engagementId,
  currentId,
  returnFocusFallbackRef,
  onSelected,
  onClose,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  currentId: string | null;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSelected: () => void;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const [selectedId, setSelectedId] = useState<string>(currentId ?? "");
  const [submitError, setSubmitError] = useState("");
  const selectMutation = useSelectEngagementIso27001Soa(access, engagementId);
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => () => {
    controllerRef.current?.abort();
    controllerRef.current = null;
  }, [scopeKey]);

  const readVersions = useCallback(
    (before: string | null, signal: AbortSignal) => listApprovedIso27001SoaVersions(access, before, signal),
    [access],
  );
  const versions = usePagedRecordsQuery(assuranceChoiceKeys.iso27001SoaVersions(access), readVersions);
  const cursor = versions.page?.nextBefore ?? null;
  const load = useRef(versions.load);
  load.current = versions.load;
  useEffect(() => {
    if (cursor !== null && versions.status === "ready" && !versions.busy) {
      void load.current(cursor);
    }
  }, [cursor, versions.status, versions.busy]);

  const options = useMemo(
    () => (versions.page?.items ?? []).map((version) => ({
      value: version.id,
      label: auditT("versionVersionNumberTitle", { versionNumber: inlineCount(version.versionNumber), title: version.title }),
    })),
    [auditT, versions.page?.items],
  );

  async function submit() {
    if (!selectedId || selectMutation.isPending) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setSubmitError("");
    try {
      await selectMutation.mutateAsync({ soaVersionId: selectedId, signal: controller.signal });
      if (controller.signal.aborted) return;
      toast.done(currentId ? auditT("iso27001StatementOfApplicabilityReplaced") : auditT("iso27001StatementOfApplicabilitySelected"));
      onSelected();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) return;
      if (failure instanceof ControlScopeError) {
        onAuthFailure();
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      setSubmitError(selectionErrorMessage(failure, auditT("couldNotSelectTheISO27001StatementOfApplicability")));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
      }
    }
  }

  const { showMissing, missingStatus } = useMissingInput(selectedId ? null : ["version", auditT("chooseAnApprovedStatementOfApplicabilityVersion")]);
  return (
    <FormDrawer
      title={currentId ? auditT("replaceISO27001StatementOfApplicability") : auditT("selectISO27001StatementOfApplicability")}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={currentId ? auditT("replaceVersion") : auditT("selectVersion")}
      isSubmitting={selectMutation.isPending}
      isDirty={selectedId !== (currentId ?? "")}
      onMissing={showMissing} disabledReason={versions.status !== "loading" && options.length === 0 ? auditT("chooseAnApprovedStatementOfApplicabilityVersion") : undefined}
      error={submitError || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {versions.status === "error" && (
        <PageFailure
          kind="load"
          title={auditT("couldNotLoadApprovedStatementsOfApplicability")}
          onRetry={() => void versions.load(cursor)}
        />
      )}
      <Selector
        label={auditT("approvedStatementOfApplicability")} status={missingStatus("version")}
        labelTooltip={auditT("onlyApprovedVersionsCanBeSharedWithTheAudit")}
        placeholder={versions.status === "loading" ? auditT("loadingApprovedVersions") : versions.page && options.length === 0 ? auditT("noApprovedVersionsYet") : auditT("chooseAnApprovedVersion")}
        options={options}
        value={selectedId || null}
        onChange={(value) => { setSelectedId(value ?? ""); setSubmitError(""); }}
        hasClear
        isDisabled={selectMutation.isPending || versions.status === "loading" || options.length === 0}
      />
    </FormDrawer>
  );
}

/**
 * Read-only `InfoDrawer` inspecting the frozen 93 Annex A entries of the engagement's selected
 * ISO 27001 Statement of Applicability via `GET /api/audit-engagements/{id}/iso-27001-soa`.
 */
function IsoSoaInspectorDrawer({
  access,
  engagementId,
  soa,
  latestDisposition,
  isOpen,
  returnFocusFallbackRef,
  onClose,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  soa: Iso27001SoaHeader;
  latestDisposition?: AuditFeedbackEvent;
  isOpen: boolean;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [domain, setDomain] = useState<DomainFilter>("all");
  const detailQuery = useEngagementIso27001Soa(access, engagementId, soa.id, isOpen);

  useEffect(() => {
    if (!isOpen) setDomain("all");
  }, [isOpen]);

  const queryError = detailQuery.error;
  useEffect(() => {
    if (!queryError) return;
    if (queryError instanceof ControlScopeError) onAuthFailure();
    else if (isNotFoundError(queryError)) onEngagementMissing();
  }, [queryError, onAuthFailure, onEngagementMissing]);

  const entries = useMemo(() => {
    const all = detailQuery.data?.entries ?? [];
    return domain === "all" ? all : all.filter((entry) => entry.domain === domain);
  }, [detailQuery.data?.entries, domain]);

  const version = detailQuery.data?.version ?? soa;

  return (
    <InfoDrawer
      title={auditT("iso27001StatementOfApplicabilityVersionVersionNumber", { versionNumber: inlineCount(version.versionNumber) })}
      subtitle={version.title}
      isOpen={isOpen}
      onClose={onClose}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <PeekBlock title={auditT("statementDetails")}>
        <Facts placement="stack">
          <MetadataListItem label={auditT("edition2")}>
            <Text>{auditT("isoIEC27001")}{version.edition}</Text>
          </MetadataListItem>
          <MetadataListItem label={auditT("status")}>
            <AuditLifecycleText
              kind="record"
              state="approved"
              detail={version.singleOperator ? auditT("noIndependentApprover") : undefined}
            />
          </MetadataListItem>
          {version.approvedAt && (
            <MetadataListItem label={auditT("approved")}>
              <DateText value={version.approvedAt} withTime />
            </MetadataListItem>
          )}
          {version.approvedBy && (
            <MetadataListItem label={auditT("approvedBy")}>
              <Person person={version.approvedBy} inline />
            </MetadataListItem>
          )}
          <MetadataListItem label={auditT("annexAScope")}>
            <Text hasTabularNumbers>
              {auditT("applicabilityCounts", { applicable: inlineCount(version.applicableCount), excluded: inlineCount(version.excludedCount) })}</Text>
          </MetadataListItem>
          {version.contentDigest && (
            <MetadataListItem label={auditT("contentFingerprint")}>
              <Identifier value={version.contentDigest} label={auditT("contentFingerprint2")} />
            </MetadataListItem>
          )}
        </Facts>
      </PeekBlock>

      {latestDisposition && (
        <PeekBlock title={auditT("reviewerDisposition")}>
          <Facts placement="stack">
            <MetadataListItem label={auditT("conclusion")}>
              <DispositionText
                disposition={latestDisposition.disposition ?? "pending_review"}
                reviewer={reviewerDisplayName(latestDisposition)}
              />
            </MetadataListItem>
            <MetadataListItem label={auditT("recorded")}>
              <DateText value={latestDisposition.recordedAt} withTime />
            </MetadataListItem>
            {latestDisposition.message && (
              <MetadataListItem label={auditT("rationale")}>
                <WrittenText>{latestDisposition.message}</WrittenText>
              </MetadataListItem>
            )}
          </Facts>
        </PeekBlock>
      )}

      <PeekBlock title={auditT("annexAControlsValue", { value: detailQuery.data?.entries.length ?? 93 })}>
        {detailQuery.isPending && !detailQuery.data ? (
          <PeekSkeleton label={auditT("loadingStatementOfApplicabilityEntries")} />
        ) : detailQuery.isError && !detailQuery.data ? (
          <PageFailure
            kind="load"
            title={auditT("couldNotLoadTheSelectedStatementOfApplicability")}
            onRetry={() => void detailQuery.refetch()}
          />
        ) : (
          <ContentStack>
            <SegmentedControl
              label={auditT("annexADomain")}
              value={domain}
              onChange={(value) => setDomain(value as DomainFilter)}
            >
              <SegmentedControlItem value="all" label={auditT("all")} />
              <SegmentedControlItem value="A.5" label="A.5" />
              <SegmentedControlItem value="A.6" label="A.6" />
              <SegmentedControlItem value="A.7" label="A.7" />
              <SegmentedControlItem value="A.8" label="A.8" />
            </SegmentedControl>
            <DividerRows aria-label={auditT("frozenAnnexAControls")}>
              {entries.map((entry) => (
                <TightStack key={entry.annexACode}>
                  <Text weight="semibold">
                    <RequirementCode>{entry.annexACode}</RequirementCode> {entry.annexATitle}
                  </Text>
                  <InlineFacts
                    items={[
                      entry.applicable ? auditT("applicable") : auditT("excluded"),
                      entry.implementationStatus ? implementationLabels()[entry.implementationStatus] : undefined,
                      entry.linkedControls.length > 0
                        ? entry.linkedControls.map((ctrl) => auditT("controltitleRevControlRevision", { controlTitle: ctrl.controlTitle, controlRevision: ctrl.controlRevision })).join(", ")
                        : entry.applicable ? auditT("noLinkedControls") : undefined,
                    ]}
                  />
                  {entry.justification && <WrittenText>{entry.justification}</WrittenText>}
                </TightStack>
              ))}
            </DividerRows>
          </ContentStack>
        )}
      </PeekBlock>
    </InfoDrawer>
  );
}

/**
 * Displays the engagement's selected approved ISO/IEC 27001:2022 Statement of Applicability version
 * for both operators and assigned reviewers, keeping reviewer dispositions visually separate from
 * the organisation's approval status.
 */
export default function SelectedIsoSoaSection({
  access,
  engagementId,
  soa,
  dispositions,
  canManage,
  canReview,
  inspectorRef,
  onChanged,
  onFeedbackCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  soa: Iso27001SoaHeader | undefined;
  dispositions: readonly AuditFeedbackEvent[];
  canManage: boolean;
  canReview: boolean;
  inspectorRef?: MutableRefObject<(() => void) | null>;
  onChanged: () => void;
  onFeedbackCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const [inspecting, setInspecting] = useState(false);
  const [selecting, setSelecting] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [removeError, setRemoveError] = useState("");
  const removeMutation = useRemoveEngagementIso27001Soa(access, engagementId);
  const removeControllerRef = useRef<AbortController | null>(null);
  const headingFallbackRef = useRef<HTMLElement | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    headingFallbackRef.current = document.getElementById("selected-iso-soa-heading");
  }, []);

  useEffect(() => () => {
    removeControllerRef.current?.abort();
    removeControllerRef.current = null;
  }, [scopeKey]);

  useEffect(() => {
    if (!inspectorRef) return;
    inspectorRef.current = soa ? () => setInspecting(true) : null;
    return () => {
      inspectorRef.current = null;
    };
  }, [inspectorRef, soa]);

  const latestDisposition = dispositions[0];

  async function confirmRemove() {
    if (removeMutation.isPending) return;
    removeControllerRef.current?.abort();
    const controller = new AbortController();
    removeControllerRef.current = controller;
    setRemoveError("");
    try {
      await removeMutation.mutateAsync({ signal: controller.signal });
      if (controller.signal.aborted) return;
      setRemoving(false);
      toast.done(auditT("iso27001StatementOfApplicabilityRemovedFromEngagement"));
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) return;
      if (failure instanceof ControlScopeError) {
        onAuthFailure();
        return;
      }
      if (isNotFoundError(failure)) {
        setRemoving(false);
        onEngagementMissing();
        return;
      }
      setRemoveError(selectionErrorMessage(failure, auditT("couldNotRemoveTheSelectedStatementOfApplicabilityTry")));
    } finally {
      if (removeControllerRef.current === controller) {
        removeControllerRef.current = null;
      }
    }
  }

  const actions = soa ? (
    <>
      <Button
        label={auditT("inspectStatement")}
        variant="secondary"
        onClick={(event) => {
          event.currentTarget.focus();
          setInspecting(true);
        }}
      />
      {canReview && (
        <ReviewerFeedbackActions
          access={access}
          engagementId={engagementId}
          selection={{ kind: "iso27001_soa", soaVersionId: soa.id }}
          subjectLabel={auditT("iso27001StatementOfApplicabilityVersionVersionNumber2", { versionNumber: inlineCount(soa.versionNumber) })}
          onCommitted={onFeedbackCommitted}
          onEngagementMissing={onEngagementMissing}
          onAuthFailure={onAuthFailure}
        />
      )}
      {canManage && access.role === "operator" && (
        <Button
          label={auditT("replaceVersion")}
          variant="secondary"
          onClick={(event) => {
            event.currentTarget.focus();
            setSelecting(true);
          }}
        />
      )}
    </>
  ) : canManage && access.role === "operator" ? (
    <Button
      label={auditT("selectVersion")}
      variant="secondary"
      onClick={(event) => {
        event.currentTarget.focus();
        setSelecting(true);
      }}
    />
  ) : undefined;

  const menu = soa && canManage && access.role === "operator" ? (
    <MoreMenu
      label={auditT("moreActionsForISO27001StatementOfApplicability")}
      alignment="end"
      items={[{
        label: auditT("removeFromEngagement"),
        variant: "destructive",
        onClick: () => { setRemoveError(""); setRemoving(true); },
      }]}
    />
  ) : undefined;

  return (
    <Region
      title={auditT("iso27001StatementOfApplicability")}
      mark={{ kind: "framework", id: "iso-iec-27001" }}
      headingId="selected-iso-soa-heading"
      isFocusTarget
      level={2}
      actions={actions}
      menu={menu}
    >
      {soa ? (
        <Facts placement="page" aria-label={auditT("selectedISO27001StatementOfApplicability")}>
          <MetadataListItem label={auditT("version2")}>
            <TightStack>
              <Text weight="semibold">{auditT("versionVersionNumberTitle", { title: soa.title, versionNumber: inlineCount(soa.versionNumber) })}</Text>
              <AuditLifecycleText
                kind="record"
                state="approved"
                detail={soa.singleOperator ? auditT("noIndependentApprover") : undefined}
              />
            </TightStack>
          </MetadataListItem>
          <MetadataListItem label={auditT("approved")}>
            <TightStack>
              {soa.approvedAt && <DateText value={soa.approvedAt} withTime />}
              {soa.approvedBy && <Person person={soa.approvedBy} inline />}
            </TightStack>
          </MetadataListItem>
          <MetadataListItem label={auditT("annexAControls")}>
            <Text hasTabularNumbers>
              {auditT("applicabilityCounts", { applicable: inlineCount(soa.applicableCount), excluded: inlineCount(soa.excludedCount) })}</Text>
          </MetadataListItem>
          <MetadataListItem label={auditT("implementation")}>
            <Text hasTabularNumbers>
              {auditT("implementationCounts", { done: inlineCount(soa.implementedCount), ongoing: inlineCount(soa.inProgressCount), missing: inlineCount(soa.notImplementedCount) })}</Text>
          </MetadataListItem>
          <MetadataListItem label={auditT("reviewerDisposition")}>
            <TightStack>
              <DispositionText
                disposition={latestDisposition?.disposition ?? "pending_review"}
                reviewer={latestDisposition ? reviewerDisplayName(latestDisposition) : undefined}
              />
              {latestDisposition && (
                <Text type="supporting" color="secondary">
                  <DateText value={latestDisposition.recordedAt} withTime />
                </Text>
              )}
            </TightStack>
          </MetadataListItem>
        </Facts>
      ) : (
        <EmptyState
          isCompact
          headingLevel={3}
          title={auditT("noISO27001StatementOfApplicabilitySelected")}
          description={auditT("selectAnApprovedISOIEC270012022StatementOf")}
        />
      )}

      <OverlayPresence value={soa && inspecting ? soa : null}>
        {(activeSoa) => (
          <IsoSoaInspectorDrawer
            access={access}
            engagementId={engagementId}
            soa={activeSoa}
            latestDisposition={latestDisposition}
            isOpen
            returnFocusFallbackRef={headingFallbackRef}
            onClose={() => setInspecting(false)}
            onEngagementMissing={onEngagementMissing}
            onAuthFailure={onAuthFailure}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={selecting && canManage && access.role === "operator"}>
        <SelectIsoSoaDrawer
          access={access}
          engagementId={engagementId}
          currentId={soa?.id ?? null}
          returnFocusFallbackRef={headingFallbackRef}
          onSelected={() => {
            setSelecting(false);
            onChanged();
          }}
          onClose={() => setSelecting(false)}
          onEngagementMissing={() => {
            setSelecting(false);
            onEngagementMissing();
          }}
          onAuthFailure={onAuthFailure}
        />
      </OverlayPresence>

      <OverlayPresence value={removing && soa ? soa : null}>
        {(activeSoa) => (
          <ConfirmDialog
            isOpen
            onClose={() => { if (!removeMutation.isPending) { setRemoving(false); setRemoveError(""); } }}
            title={auditT("removeVersionVersionNumberFromThisEngagement", { versionNumber: inlineCount(activeSoa.versionNumber) })}
            description={auditT("theAuditTeamWillNoLongerSeeThisStatement")}
            error={removeError || undefined}
            actionLabel={auditT("remove")}
            actionVariant="destructive"
            cancelLabel={auditT("cancel")}
            isBusy={removeMutation.isPending}
            returnFocusFallbackRef={headingFallbackRef}
            onConfirm={() => void confirmRemove()}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
