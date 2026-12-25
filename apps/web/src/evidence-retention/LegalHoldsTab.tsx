import { Trans, useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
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
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../shared/formFocus";
import { retentionKeys, retentionScope, useReleaseLegalHoldMutation, useRetentionScopeGuard } from "./queries";
import { isRetentionScopeFailure, readLegalHolds, retentionErrorKey } from "./transport";
import {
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
  const { t } = useTranslation("workspace-admin");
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
    ? t("retention.holds.reasonRequired")
    : codePointLength(trimmedReason) > RETENTION_REASON_MAX
      ? t("retention.error.limit", { limit: formatNumber(RETENTION_REASON_MAX) })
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
          toast.done(t("retention.holds.released", { title: response.hold.title }));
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
          setReleaseError(retentionErrorKey(failure, "retention.holds.releaseFailed"));
        },
      },
    );
  }

  const columns: TableColumn<LegalHold>[] = [
    {
      key: "title",
      header: t("retention.holds.hold"),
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
      header: t("retention.holds.scope"),
      width: proportional(1.6),
      renderCell: (hold) => (
        <ItemLines
          lead={<Text>{t(`retention.classes.${hold.evidenceClass}`)}</Text>}
          supporting={hold.recordId
            ? <InlineFacts items={[hold.documentTitle, <TruncatedMachineValue key="rec" value={hold.recordId} as="span" />]} />
            : t("retention.entireClass")}
        />
      ),
    },
    {
      key: "placed",
      header: t("retention.holds.placed"),
      width: proportional(1.3),
      renderCell: (hold) => (
        <TightStack>
          <Person
            person={hold.placedBy}
            markers={hold.placedBy.id === access.memberId ? t("retention.you") : undefined}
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
      header: t("retention.holds.status"),
      width: proportional(1.3),
      renderCell: (hold) => <HoldStatusCell hold={hold} />,
    },
    ...(effectiveCanManage
      ? [{
        key: "actions",
        header: <VisuallyHidden>{t("retention.holds.actions")}</VisuallyHidden>,
        width: pixel(64),
        renderCell: (hold: LegalHold) => !hold.releasedAt ? (
          <MoreMenu
            ref={(el) => {
              if (el) holdMenuRefs.current.set(hold.id, el);
              else holdMenuRefs.current.delete(hold.id);
            }}
            label={t("retention.holds.moreActions", { title: hold.title })}
            alignment="end"
            items={[
              {
                label: t("retention.holds.release"),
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
      header: t("retention.blockerKind.legal_hold"),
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
                t(`retention.classes.${hold.evidenceClass}`),
                hold.documentTitle,
                hold.recordId
                  ? <TruncatedMachineValue key="rec" value={hold.recordId} as="span" />
                  : t("retention.holds.whole"),
                <Trans ns="workspace-admin" i18nKey="retention.holds.placedDate" components={{ date: <DateText value={hold.placedAt} /> }} />,
              ]}
            />
          )}
          body={(
            <Text color="secondary">
              {hold.releasedAt && hold.releaseReason ? t("retention.holds.releasedReason", { reason: hold.releaseReason }) : hold.reason}
            </Text>
          )}
        />
      ),
    },
    ...(effectiveCanManage
      ? [{
        key: "actions",
        header: <VisuallyHidden>{t("retention.holds.actions")}</VisuallyHidden>,
        width: pixel(64),
        renderCell: (hold: LegalHold) => !hold.releasedAt ? (
          <MoreMenu
            ref={(el) => {
              if (el) holdMenuRefs.current.set(hold.id, el);
              else holdMenuRefs.current.delete(hold.id);
            }}
            label={t("retention.holds.moreActions", { title: hold.title })}
            alignment="end"
            items={[
              {
                label: t("retention.holds.release"),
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
    ? t("retention.holds.count", { count: holds.length, value: formatNumber(holds.length) })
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
        title={t("retention.holds.unavailable")}
        description={t("retention.holds.access")}
        action={onAccessChange
          ? <Button label={t("retention.recheck")} variant="secondary" onClick={() => onAccessChange()} />
          : undefined}
      />
    );
  }

  const pagination = showPagination ? (
    <Pager
      label={t("retention.holds.pages")}
      page={pageNumber}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={holds.length}
      hasMore={hasMore}
      isDisabled={holdsQuery.isFetching || holdsQuery.isPlaceholderData}
      onChange={handlePageChange}
    />
  ) : undefined;

  return (
    <ContentStack as="section" aria-label={t("retention.legalHolds")}>
      {holdsQuery.isError && (
        <PageFailure
          kind={holds.length > 0 ? "refresh" : "load"}
          announcement="alert"
          headingLevel={2}
          title={t("retention.holds.loadFailed")}
          description={holds.length > 0 ? t("retention.holds.last") : t("retention.holds.retry")}
          onRetry={() => void holdsQuery.refetch()}
        />
      )}

      {holdsQuery.isPending && holds.length === 0 ? (
        <RegionSkeleton label={t("retention.holds.loading")} rows={3} />
      ) : holdsQuery.isError && holds.length === 0 ? null : holds.length === 0 && pageNumber > 1 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={t("retention.holds.emptyPage")}
          description={t("retention.holds.return")}
          actions={<Button label={t("retention.firstPage")} variant="secondary" onClick={() => handlePageChange(1)} />}
        />
      ) : holds.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={status === "released" ? t("retention.holds.noReleased") : t("retention.holds.empty")}
          description={status === "released"
            ? t("retention.holds.releasedHint")
            : t("retention.holds.emptyHint")}
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label={t("retention.legalHolds")}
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
        cancelLabel={t("cancel")}
        isOpen={releasingHold !== null}
        onClose={closeRelease}
        title={releasingHold ? t("retention.holds.releaseQuestion", { title: releasingHold.title }) : t("retention.holds.releaseTitle")}
        consequence={t("retention.holds.consequence")}
        reasonLabel={t("retention.holds.reason")}
        reasonPlaceholder={t("retention.holds.reasonPlaceholder")}
        reasonValue={releaseReason}
          onReasonChange={(value) => {
            setReleaseReason(value);
            if (releaseError) setReleaseError("");
          }}
          reasonError={releaseSubmitted ? reasonValidationError : undefined}
          actionLabel={t("retention.holds.release")}
          actionVariant="destructive"
          isSubmitting={releaseMutation.isPending}
          error={releaseError ? t(releaseError) : undefined}
        onSubmit={submitRelease}
      />
    </ContentStack>
  );
}
