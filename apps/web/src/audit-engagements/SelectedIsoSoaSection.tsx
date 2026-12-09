import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState, type MutableRefObject, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { SELECTION_LIST_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, DividerRows, Facts, InlineFacts, MachineText, Region, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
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

type DomainFilter = "all" | "A.5" | "A.6" | "A.7" | "A.8";

const IMPLEMENTATION_LABELS: Record<NonNullable<Iso27001SoaEntry["implementationStatus"]>, string> = {
  implemented: "Implemented",
  in_progress: "In progress",
  not_implemented: "Not implemented",
};

function selectionErrorMessage(error: unknown, fallback: string): string {
  if (!(error instanceof EngagementApiError)) return fallback;
  switch (error.code) {
    case "iso27001_soa_not_approved":
      return "Only an approved ISO 27001 Statement of Applicability version can be selected.";
    case "audit_selection_limit":
      return `This engagement already holds the maximum of ${SELECTION_LIST_MAX} selected records.`;
    case "engagement_completed":
    case "engagement_revoked":
      return "This engagement is closed, so its selections cannot be changed.";
    case "conflict":
      return "This Statement of Applicability already has reviewer feedback and cannot be replaced or removed.";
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

  const onAccessError = useCallback((failure: unknown) => {
    if (isAuthError(failure)) onAuthFailure(failure);
  }, [onAuthFailure]);

  const readVersions = useCallback(
    (before: string | null, signal: AbortSignal) => listApprovedIso27001SoaVersions(access, before, signal),
    [access],
  );
  const versions = usePagedRecordsQuery(assuranceChoiceKeys.iso27001SoaVersions(access), readVersions, onAccessError);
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
      label: `Version ${version.versionNumber} · ${version.title}`,
    })),
    [versions.page?.items],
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
      toast.done(currentId ? "ISO 27001 Statement of Applicability replaced." : "ISO 27001 Statement of Applicability selected.");
      onSelected();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure) || failure instanceof ControlScopeError) {
        onAuthFailure(isAuthError(failure) ? failure : undefined);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      setSubmitError(selectionErrorMessage(failure, "Could not select the ISO 27001 Statement of Applicability. Try again."));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
      }
    }
  }

  return (
    <FormDrawer
      title={currentId ? "Replace ISO 27001 Statement of Applicability" : "Select ISO 27001 Statement of Applicability"}
      subtitle="Only approved versions can be shared with the audit team."
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={currentId ? "Replace version" : "Select version"}
      isSubmitting={selectMutation.isPending}
      isDirty={selectedId !== (currentId ?? "")}
      disabledReason={!selectedId ? "Choose an approved Statement of Applicability version." : undefined}
      error={submitError || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {versions.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load approved Statements of Applicability."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void versions.load(cursor)} />}
        />
      )}
      <Selector
        label="Approved Statement of Applicability"
        placeholder={versions.status === "loading" ? "Loading approved versions…" : options.length > 0 ? "Choose an approved version" : "No approved versions yet"}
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
  const [domain, setDomain] = useState<DomainFilter>("all");
  const detailQuery = useEngagementIso27001Soa(access, engagementId, soa.id, isOpen);

  useEffect(() => {
    if (!isOpen) setDomain("all");
  }, [isOpen]);

  const queryError = detailQuery.error;
  useEffect(() => {
    if (!queryError) return;
    if (queryError instanceof ControlScopeError) onAuthFailure();
    else if (isAuthError(queryError)) onAuthFailure(queryError);
    else if (isNotFoundError(queryError)) onEngagementMissing();
  }, [queryError, onAuthFailure, onEngagementMissing]);

  const entries = useMemo(() => {
    const all = detailQuery.data?.entries ?? [];
    return domain === "all" ? all : all.filter((entry) => entry.domain === domain);
  }, [detailQuery.data?.entries, domain]);

  const version = detailQuery.data?.version ?? soa;

  return (
    <InfoDrawer
      title={`ISO 27001 Statement of Applicability · Version ${version.versionNumber}`}
      subtitle={version.title}
      isOpen={isOpen}
      onClose={onClose}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <PeekBlock title="Statement details">
        <Facts placement="stack">
          <MetadataListItem label="Edition">
            <Text>ISO/IEC 27001:{version.edition}</Text>
          </MetadataListItem>
          <MetadataListItem label="Status">
            <LifecycleText
              kind="record"
              state="approved"
              detail={version.singleOperator ? NO_INDEPENDENT_APPROVER : undefined}
            />
          </MetadataListItem>
          {version.approvedAt && (
            <MetadataListItem label="Approved">
              <DateText value={version.approvedAt} withTime />
            </MetadataListItem>
          )}
          {version.approvedBy && (
            <MetadataListItem label="Approved by">
              <Person person={version.approvedBy} inline />
            </MetadataListItem>
          )}
          <MetadataListItem label="Annex A scope">
            <Text hasTabularNumbers>
              {version.applicableCount} applicable · {version.excludedCount} excluded
            </Text>
          </MetadataListItem>
          {version.contentDigest && (
            <MetadataListItem label="Content fingerprint">
              <Identifier value={version.contentDigest} label="content fingerprint" />
            </MetadataListItem>
          )}
        </Facts>
      </PeekBlock>

      {latestDisposition && (
        <PeekBlock title="Reviewer disposition">
          <Facts placement="stack">
            <MetadataListItem label="Conclusion">
              <DispositionText
                disposition={latestDisposition.disposition ?? "pending_review"}
                reviewer={reviewerDisplayName(latestDisposition)}
              />
            </MetadataListItem>
            <MetadataListItem label="Recorded">
              <DateText value={latestDisposition.recordedAt} withTime />
            </MetadataListItem>
            {latestDisposition.message && (
              <MetadataListItem label="Rationale">
                <WrittenText>{latestDisposition.message}</WrittenText>
              </MetadataListItem>
            )}
          </Facts>
        </PeekBlock>
      )}

      <PeekBlock title={`Annex A controls (${detailQuery.data?.entries.length ?? 93})`}>
        {detailQuery.isPending && !detailQuery.data ? (
          <PeekSkeleton label="Loading Statement of Applicability entries" />
        ) : detailQuery.isError && !detailQuery.data ? (
          <Banner
            status="error"
            role="alert"
            title="Could not load the selected Statement of Applicability."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
          />
        ) : (
          <ContentStack>
            <SegmentedControl
              label="Annex A domain"
              value={domain}
              onChange={(value) => setDomain(value as DomainFilter)}
            >
              <SegmentedControlItem value="all" label="All" />
              <SegmentedControlItem value="A.5" label="A.5" />
              <SegmentedControlItem value="A.6" label="A.6" />
              <SegmentedControlItem value="A.7" label="A.7" />
              <SegmentedControlItem value="A.8" label="A.8" />
            </SegmentedControl>
            <DividerRows aria-label="Frozen Annex A controls">
              {entries.map((entry) => (
                <TightStack key={entry.annexACode}>
                  <Text weight="semibold">
                    <MachineText as="span">{entry.annexACode}</MachineText> {entry.annexATitle}
                  </Text>
                  <InlineFacts
                    items={[
                      entry.applicable ? "Applicable" : "Excluded",
                      entry.implementationStatus ? IMPLEMENTATION_LABELS[entry.implementationStatus] : undefined,
                      entry.linkedControls.length > 0
                        ? entry.linkedControls.map((ctrl) => `${ctrl.controlTitle} (rev ${ctrl.controlRevision})`).join(", ")
                        : entry.applicable ? "No linked controls" : undefined,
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
      toast.done("ISO 27001 Statement of Applicability removed from engagement.");
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure) || failure instanceof ControlScopeError) {
        onAuthFailure(isAuthError(failure) ? failure : undefined);
        return;
      }
      if (isNotFoundError(failure)) {
        setRemoving(false);
        onEngagementMissing();
        return;
      }
      setRemoveError(selectionErrorMessage(failure, "Could not remove the selected Statement of Applicability. Try again."));
    } finally {
      if (removeControllerRef.current === controller) {
        removeControllerRef.current = null;
      }
    }
  }

  const actions = soa ? (
    <>
      <Button
        label="Inspect statement"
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
          subjectLabel={`ISO 27001 Statement of Applicability Version ${soa.versionNumber}`}
          onCommitted={onFeedbackCommitted}
          onEngagementMissing={onEngagementMissing}
          onAuthFailure={onAuthFailure}
        />
      )}
      {canManage && access.role === "operator" && (
        <Button
          label="Replace version"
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
      label="Select version"
      variant="secondary"
      onClick={(event) => {
        event.currentTarget.focus();
        setSelecting(true);
      }}
    />
  ) : undefined;

  const menu = soa && canManage && access.role === "operator" ? (
    <MoreMenu
      label="More actions for ISO 27001 Statement of Applicability"
      alignment="end"
      items={[{
        label: "Remove from engagement",
        variant: "destructive",
        onClick: () => { setRemoveError(""); setRemoving(true); },
      }]}
    />
  ) : undefined;

  return (
    <Region
      title="ISO 27001 Statement of Applicability"
      mark={{ kind: "framework", id: "iso-iec-27001" }}
      headingId="selected-iso-soa-heading"
      isFocusTarget
      level={2}
      actions={actions}
      menu={menu}
    >
      {soa ? (
        <Facts placement="page" aria-label="Selected ISO 27001 Statement of Applicability">
          <MetadataListItem label="Version">
            <TightStack>
              <Text weight="semibold">Version {soa.versionNumber} · {soa.title}</Text>
              <LifecycleText
                kind="record"
                state="approved"
                detail={soa.singleOperator ? NO_INDEPENDENT_APPROVER : undefined}
              />
            </TightStack>
          </MetadataListItem>
          <MetadataListItem label="Approved">
            <TightStack>
              {soa.approvedAt && <DateText value={soa.approvedAt} withTime />}
              {soa.approvedBy && <Person person={soa.approvedBy} inline />}
            </TightStack>
          </MetadataListItem>
          <MetadataListItem label="Annex A controls">
            <Text hasTabularNumbers>
              {soa.applicableCount} applicable · {soa.excludedCount} excluded
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Implementation">
            <Text hasTabularNumbers>
              {soa.implementedCount} implemented · {soa.inProgressCount} in progress · {soa.notImplementedCount} not implemented
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Reviewer disposition">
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
          title="No ISO 27001 Statement of Applicability selected"
          description="Select an approved ISO/IEC 27001:2022 Statement of Applicability version to share with the audit team."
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
            title={`Remove Version ${activeSoa.versionNumber} from this engagement?`}
            description="The audit team will no longer see this Statement of Applicability version in this engagement. The approved version remains in your ISO 27001 workspace."
            error={removeError || undefined}
            actionLabel="Remove"
            actionVariant="destructive"
            cancelLabel="Cancel"
            isBusy={removeMutation.isPending}
            returnFocusFallbackRef={headingFallbackRef}
            onConfirm={() => void confirmRemove()}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
