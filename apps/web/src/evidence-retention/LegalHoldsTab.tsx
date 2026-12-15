import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { apiErrorCode, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  InlineFacts,
  ItemLines,
  PageFailure,
  RegisterTable,
  TightStack,
  TruncatedMachineValue,
} from "../ui/layout";
import { ReasonDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "./formFocus";
import { retentionKeys, retentionScope, useReleaseLegalHoldMutation, useRetentionScopeGuard } from "./queries";
import { isRetentionScopeFailure, readLegalHolds, retentionErrorMessage } from "./transport";
import {
  EVIDENCE_CLASS_LABELS,
  RETENTION_REASON_MAX,
  type EvidenceRetentionClass,
  type LegalHold,
  type LegalHoldStatusFilter,
} from "./types";

function HoldStatusCell({ hold }: { hold: LegalHold }) {
  if (!hold.releasedAt) {
    return <LifecycleText kind="retention" state="active_hold" />;
  }
  return (
    <TightStack>
      <LifecycleText kind="retention" state="released" date={hold.releasedAt} />
      {hold.releasedBy && <Person person={hold.releasedBy} size="supporting" inline />}
      {hold.releaseReason && (
        <Text color="secondary">{hold.releaseReason}</Text>
      )}
    </TightStack>
  );
}

export function LegalHoldsTab({
  access,
  status,
  evidenceClass,
  canManageLegalHolds,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onHoldUpdated,
  onCountChange,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  status: LegalHoldStatusFilter;
  evidenceClass: EvidenceRetentionClass | "all";
  canManageLegalHolds: boolean;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onHoldUpdated?: (holdId: string) => void;
  onCountChange?: (count: string | undefined) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const { unavailable: scopeUnavailable, rejectScope } = useRetentionScopeGuard(access, onAccessChange);
  const filterScope = `${retentionScope(access)}:${status}:${evidenceClass}`;
  const [paging, setPaging] = useState<{ scope: string; cursors: Array<string | null> }>({
    scope: filterScope,
    cursors: [null],
  });

  const cursors = paging.scope === filterScope ? paging.cursors : [null];
  const pageNumber = cursors.length;
  const currentCursor = cursors[pageNumber - 1] ?? null;

  const holdsQuery = useQuery({
    queryKey: [...retentionKeys.holds(access, status, evidenceClass), currentCursor ?? "first"],
    queryFn: ({ signal }) => readLegalHolds(access, { status, evidenceClass, before: currentCursor }, signal),
    enabled: !scopeUnavailable,
    placeholderData: keepPreviousData,
  });
  const releaseMutation = useReleaseLegalHoldMutation(access);

  const [releasingHold, setReleasingHold] = useState<LegalHold | null>(null);
  const [releaseReason, setReleaseReason] = useState("");
  const [releaseSubmitted, setReleaseSubmitted] = useState(false);
  const [releaseError, setReleaseError] = useState("");
  const releaseTriggerRef = useRef<HTMLElement | null>(null);
  const holdMenuRefs = useRef(new Map<string, HTMLButtonElement | null>());
  const { getRequestId: getReleaseRequestId, rotateRequestId: rotateReleaseRequestId } = useStableRequestId(
    JSON.stringify([releasingHold?.id ?? "", releaseReason.trim()]),
  );

  const holdsError = holdsQuery.error;
  useLayoutEffect(() => {
    if (holdsError) rejectScope(holdsError);
  }, [holdsError, rejectScope]);

  const unavailable = scopeUnavailable || isRetentionScopeFailure(holdsError);
  const holds = unavailable ? [] : (holdsQuery.data?.holds ?? []);
  const effectiveCanManage = holdsQuery.data?.canManageLegalHolds ?? canManageLegalHolds;
  const nextBefore = !unavailable && !holdsQuery.isPlaceholderData
    ? (holdsQuery.data?.nextBefore ?? null)
    : null;
  const hasMore = nextBefore !== null;

  function handlePageChange(target: number) {
    if (holdsQuery.isFetching || holdsQuery.isPlaceholderData || target < 1 || target === pageNumber) {
      return;
    }
    if (target < pageNumber) {
      onRecentlySavedEnd?.();
      setPaging({ scope: filterScope, cursors: cursors.slice(0, Math.max(1, target)) });
    } else if (target > pageNumber && nextBefore !== null) {
      onRecentlySavedEnd?.();
      setPaging({ scope: filterScope, cursors: [...cursors, nextBefore] });
    }
  }

  function openRelease(hold: LegalHold) {
    releaseTriggerRef.current = holdMenuRefs.current.get(hold.id) ?? captureExpandedMenuTrigger();
    rotateReleaseRequestId();
    setReleasingHold(hold);
    setReleaseReason("");
    setReleaseSubmitted(false);
    setReleaseError("");
  }

  function closeRelease() {
    if (releaseMutation.isPending) return;
    setReleasingHold(null);
    setReleaseReason("");
    setReleaseSubmitted(false);
    setReleaseError("");
    const trigger = releaseTriggerRef.current;
    releaseTriggerRef.current = null;
    restoreTriggerFocus(trigger);
  }

  const trimmedReason = releaseReason.trim();
  const reasonValidationError = !trimmedReason
    ? "Enter the reason for releasing this legal hold."
    : codePointLength(trimmedReason) > RETENTION_REASON_MAX
      ? `Enter at most ${RETENTION_REASON_MAX.toLocaleString()} characters.`
      : undefined;

  function submitRelease() {
    if (!releasingHold) return;
    setReleaseSubmitted(true);
    setReleaseError("");
    if (reasonValidationError) return;
    releaseMutation.mutate(
      { holdId: releasingHold.id, reason: trimmedReason, requestId: getReleaseRequestId("hold-rel") },
      {
        onSuccess: (response) => {
          rotateReleaseRequestId();
          if (status === "all") onHoldUpdated?.(response.hold.id);
          toast.done(`Legal hold "${response.hold.title}" released.`);
          setReleasingHold(null);
          setReleaseReason("");
          setReleaseSubmitted(false);
          setReleaseError("");
        },
        onError: (failure) => {
          if (rejectScope(failure)) {
            setReleasingHold(null);
            setReleaseReason("");
            setReleaseSubmitted(false);
            setReleaseError("");
            return;
          }
          if (apiErrorCode(failure) === "request_id_reused") {
            rotateReleaseRequestId();
          }
          setReleaseError(retentionErrorMessage(failure, "Legal hold could not be released. Try again."));
        },
      },
    );
  }

  const columns: TableColumn<LegalHold>[] = [
    {
      key: "title",
      header: "Hold",
      width: proportional(1.9),
      renderCell: (hold) => (
        <ItemLines
          lead={<Text weight="semibold">{hold.title}</Text>}
          body={<Text color="secondary">{hold.reason}</Text>}
        />
      ),
    },
    {
      key: "scope",
      header: "Scope & target",
      width: proportional(1.6),
      renderCell: (hold) => (
        <ItemLines
          lead={<Text>{EVIDENCE_CLASS_LABELS[hold.evidenceClass]}</Text>}
          supporting={hold.recordId
            ? <TruncatedMachineValue value={hold.recordId} />
            : "Entire evidence class"}
        />
      ),
    },
    {
      key: "placed",
      header: "Placed",
      width: proportional(1.3),
      renderCell: (hold) => (
        <TightStack>
          <Person
            person={hold.placedBy}
            markers={hold.placedBy.id === access.memberId ? "You" : undefined}
            size="supporting"
            inline
          />
          <Text type="supporting" color="secondary" hasTabularNumbers>
            <DateText value={hold.placedAt} withTime />
          </Text>
        </TightStack>
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1.3),
      renderCell: (hold) => <HoldStatusCell hold={hold} />,
    },
    ...(effectiveCanManage
      ? [{
        key: "actions",
        header: <VisuallyHidden>Actions</VisuallyHidden>,
        width: pixel(64),
        renderCell: (hold: LegalHold) => !hold.releasedAt ? (
          <MoreMenu
            ref={(el) => {
              if (el) holdMenuRefs.current.set(hold.id, el);
              else holdMenuRefs.current.delete(hold.id);
            }}
            label={`More actions for ${hold.title}`}
            alignment="end"
            items={[
              {
                label: "Release hold",
                variant: "destructive",
                onClick: () => openRelease(hold),
              },
            ]}
          />
        ) : null,
      }]
      : []),
  ];

  const narrowColumns: TableColumn<LegalHold>[] = [
    {
      key: "hold",
      header: "Legal hold",
      width: proportional(1),
      renderCell: (hold) => (
        <ItemLines
          lead={<Text weight="semibold">{hold.title}</Text>}
          supporting={(
            <InlineFacts
              items={[
                hold.releasedAt
                  ? <LifecycleText key="status" kind="retention" state="released" date={hold.releasedAt} size="supporting" />
                  : <LifecycleText key="status" kind="retention" state="active_hold" size="supporting" />,
                EVIDENCE_CLASS_LABELS[hold.evidenceClass],
                hold.recordId
                  ? <TruncatedMachineValue key="rec" value={hold.recordId} as="span" />
                  : "Entire class",
                <>Placed <DateText value={hold.placedAt} /></>,
              ]}
            />
          )}
          body={(
            <Text color="secondary">
              {hold.releasedAt && hold.releaseReason ? `Released: ${hold.releaseReason}` : hold.reason}
            </Text>
          )}
        />
      ),
    },
    ...(effectiveCanManage
      ? [{
        key: "actions",
        header: <VisuallyHidden>Actions</VisuallyHidden>,
        width: pixel(64),
        renderCell: (hold: LegalHold) => !hold.releasedAt ? (
          <MoreMenu
            ref={(el) => {
              if (el) holdMenuRefs.current.set(hold.id, el);
              else holdMenuRefs.current.delete(hold.id);
            }}
            label={`More actions for ${hold.title}`}
            alignment="end"
            items={[
              {
                label: "Release hold",
                variant: "destructive",
                onClick: () => openRelease(hold),
              },
            ]}
          />
        ) : null,
      }]
      : []),
  ];

  const showPagination = pageNumber > 1 || hasMore;
  const countText = !unavailable && holdsQuery.data
    ? `${holds.length.toLocaleString()} ${holds.length === 1 ? "hold" : "holds"}`
    : undefined;

  useEffect(() => {
    onCountChange?.(countText);
    return () => onCountChange?.(undefined);
  }, [countText, onCountChange]);

  if (unavailable) {
    return (
      <PageFailure
        kind="denied"
        headingLevel={2}
        title="Legal holds unavailable"
        description="Could not confirm access to legal holds in this workspace."
        action={onAccessChange
          ? <Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />
          : undefined}
      />
    );
  }

  const pagination = showPagination ? (
    <Pager
      label="Legal hold pages"
      page={pageNumber}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={holds.length}
      hasMore={hasMore}
      isDisabled={holdsQuery.isFetching || holdsQuery.isPlaceholderData}
      onChange={handlePageChange}
    />
  ) : undefined;

  return (
    <ContentStack as="section" aria-label="Legal holds">
      {holdsQuery.isError && (
        <PageFailure
          kind={holds.length > 0 ? "refresh" : "load"}
          announcement="alert"
          headingLevel={2}
          title="Could not load legal holds"
          description={holds.length > 0 ? "Showing the last loaded holds." : "Try loading legal holds again."}
          onRetry={() => void holdsQuery.refetch()}
        />
      )}

      {holdsQuery.isPending && holds.length === 0 ? (
        <RegionSkeleton label="Loading legal holds" rows={3} />
      ) : holdsQuery.isError && holds.length === 0 ? null : holds.length === 0 && pageNumber > 1 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="No legal holds on this page"
          description="Return to the first page to see recorded legal holds."
          actions={<Button label="Go to first page" variant="secondary" onClick={() => handlePageChange(1)} />}
        />
      ) : holds.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={status === "released" ? "No released legal holds" : "No legal holds"}
          description={status === "released"
            ? "Released legal holds and their recorded reasons appear here."
            : "Active legal holds preserve covered records across scheduled deletions and erasure requests."}
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Legal holds"
          aria-busy={holdsQuery.isFetching}
          data={holds}
          idKey="id"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={onRecentlySavedEnd}
          pagination={pagination}
        />
      )}

      <ReasonDialog
        isOpen={releasingHold !== null}
        onClose={closeRelease}
        title={releasingHold ? `Release legal hold "${releasingHold.title}"?` : "Release legal hold"}
        consequence="Releasing this hold allows covered records to follow their retention schedule and erasure rules once no other hold applies. The release timestamp, actor, and reason stay recorded."
        reasonLabel="Release reason"
        reasonPlaceholder="Explain why this legal hold is no longer required"
        reasonValue={releaseReason}
          onReasonChange={(value) => {
            setReleaseReason(value);
            if (releaseError) setReleaseError("");
          }}
          reasonError={releaseSubmitted ? reasonValidationError : undefined}
          actionLabel="Release hold"
          actionVariant="destructive"
          isSubmitting={releaseMutation.isPending}
          error={releaseError || undefined}
        onSubmit={submitRelease}
      />
    </ContentStack>
  );
}
