import { formatCount, formatDate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  EmptyState,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  PageFailure,
  ProseMeasure,
  Region,
  RegisterTable,
  RowHoverActions,
  TightStack,
} from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { todayUtcDate } from "./labels";
import {
  invalidateRiskAssessmentQueries,
  riskAssessmentKeys,
  riskAssessmentMethodQuery,
  riskAssessmentSnapshotsQuery,
} from "./queries";
import RiskMethodDrawer from "./RiskMethodDrawer";
import RiskSnapshotDrawer from "./RiskSnapshotDrawer";
import { iso27001Href, type Iso27001NavigateOptions, type Iso27001Route } from "./route";
import {
  createRiskAssessmentSnapshot,
  exportRiskAssessmentSnapshot,
  type Iso27001RiskSummary,
  type RiskAssessmentSnapshot,
  type RiskAssessmentSnapshotHeader,
  type RiskSnapshotFormat,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";
import { saveBlob } from "../shared/download";

function FreezeSnapshotDialog({
  access,
  onCreated,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onCreated: (snapshot: RiskAssessmentSnapshot) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [title, setTitle] = useState(t("iso27001RiskAssessmentSnapshot", { value: formatDate(todayUtcDate()) }));
  const [notes, setNotes] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("risk-snap"));
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  const trimmedTitle = trimProgramText(title);
  const trimmedNotes = trimProgramText(notes);
  const titleMissing = trimmedTitle.length === 0;
  const titleTooLong = codePointLength(trimmedTitle) > TITLE_MAX;
  const notesTooLong = codePointLength(trimmedNotes) > TEXT_MAX;

  async function handleSubmit() {
    setSubmitted(true);
    if (titleMissing || titleTooLong || notesTooLong || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const response = await createRiskAssessmentSnapshot(
        access,
        {
          title: trimmedTitle,
          notes: trimmedNotes || null,
        },
        requestIdRef.current,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      onCreated(response.snapshot);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (apiErrorCode(failure) === "request_id_reused") {
        requestIdRef.current = createRequestId("risk-snap");
      }
      setError(t("couldNotFreezeTheRiskAssessmentSnapshot"));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("freezeRiskAssessmentSnapshot")}
      subtitle={t("capturesAnImmutableDatedCopyOfThe")}
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("freezeSnapshot")}
      isSubmitting={busy}
      error={error || undefined}
      disabledReason={
        titleTooLong
          ? t("keepTheTitleWithinCharacters", { limit: formatCount(TITLE_MAX) })
          : notesTooLong
            ? t("keepNotesWithinCharacters", { limit: formatCount(TEXT_MAX) })
            : undefined
      }
    >
      <Text color="secondary">
        {t("laterEditsToLiveRisksTreatmentPlan")}</Text>
      <TextInput
        label={t("snapshotTitle")}
        value={title}
        onChange={(value) => {
          setTitle(value);
          requestIdRef.current = createRequestId("risk-snap");
          setError("");
        }}
        isDisabled={busy}
        status={
          submitted && titleMissing
            ? { type: "error", message: t("enterASnapshotTitle") }
            : titleTooLong
              ? { type: "error", message: t("keepTheTitleWithinCharacters", { limit: formatCount(TITLE_MAX) }) }
              : undefined
        }
      />
      <TextArea
        label={t("notes")}
        labelTooltip={t("optionalContextSuchAsAuditCycleOr")}
        value={notes}
        onChange={(value) => {
          setNotes(value);
          requestIdRef.current = createRequestId("risk-snap");
          setError("");
        }}
        rows={3}
        maxLength={TEXT_MAX}
        isOptional
        isDisabled={busy}
        status={notesTooLong ? { type: "error", message: t("keepNotesWithinCharacters", { limit: formatCount(TEXT_MAX) }) } : undefined}
      />
    </FormDialog>
  );
}

export default function RisksSection({
  access,
  route,
  riskSummary,
  canManageRisk,
  freezeRequested,
  documentMethodRequested,
  onClearExternalRequests,
  onNavigate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: Iso27001Route;
  riskSummary: Iso27001RiskSummary;
  canManageRisk: boolean;
  freezeRequested: boolean;
  documentMethodRequested: boolean;
  onClearExternalRequests: () => void;
  onNavigate: (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [methodDrawerOpen, setMethodDrawerOpen] = useState(false);
  const [freezeDialogOpen, setFreezeDialogOpen] = useState(false);
  const [exportingId, setExportingId] = useState<string | null>(null);
  const exportControllerRef = useRef<AbortController | null>(null);
  const rowTriggerRefs = useRef<Map<string, HTMLElement>>(new Map());
  const snapshotFocusFallbackRef = useRef<HTMLElement | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setExportingId(null);
    return () => {
      exportControllerRef.current?.abort();
      exportControllerRef.current = null;
    };
  }, [scopeKey]);

  const incompletePdf = useIncompletePdf();
  const reportFormats: [RiskSnapshotFormat, string][] = [["pdf", t("pdf")], ["docx", t("docx")]];
  const methodQuery = useQuery(riskAssessmentMethodQuery(access, true));
  const snapshotsQuery = useQuery(riskAssessmentSnapshotsQuery(access, true));

  useEffect(() => {
    if (freezeRequested) {
      setFreezeDialogOpen(true);
      onClearExternalRequests();
    }
  }, [freezeRequested, onClearExternalRequests]);

  useEffect(() => {
    if (documentMethodRequested) {
      setMethodDrawerOpen(true);
      onClearExternalRequests();
    }
  }, [documentMethodRequested, onClearExternalRequests]);

  const method = methodQuery.data?.method ?? null;
  const snapshots = snapshotsQuery.data ?? [];

  useEffect(() => {
    if (route.snapshot) {
      snapshotFocusFallbackRef.current =
        rowTriggerRefs.current.get(route.snapshot)
        ?? document.getElementById("iso27001-risk-snapshots-heading");
    } else if (!snapshotFocusFallbackRef.current?.isConnected) {
      snapshotFocusFallbackRef.current = document.getElementById("iso27001-risk-snapshots-heading");
    }
  }, [route.snapshot, snapshots]);

  function registerSnapshotTrigger(id: string) {
    return (node: HTMLElement | null) => {
      if (node) rowTriggerRefs.current.set(id, node);
      else rowTriggerRefs.current.delete(id);
    };
  }

  async function handleExportSnapshot(id: string, format: RiskSnapshotFormat, allowMissingCharacters = false) {
    if (exportingId) return;
    exportControllerRef.current?.abort();
    const controller = new AbortController();
    exportControllerRef.current = controller;
    setExportingId(id);
    try {
      const downloaded = await exportRiskAssessmentSnapshot(access, id, format, controller.signal, allowMissingCharacters);
      if (controller.signal.aborted) return;
      saveBlob(downloaded.blob, downloaded.filename);
      toast.done(format === "json"
        ? t("riskAssessmentSnapshotExported")
        : t("downloaded", { filename: downloaded.filename }));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (!incompletePdf.offer(failure, () => void handleExportSnapshot(id, format, true))) {
        toast.failed(t("couldNotExportTheRiskAssessmentSnapshot"));
      }
    } finally {
      if (exportControllerRef.current === controller) {
        exportControllerRef.current = null;
        if (!controller.signal.aborted) setExportingId(null);
      }
    }
  }

  const snapshotColumns: TableColumn<RiskAssessmentSnapshotHeader>[] = [
    {
      key: "title",
      header: t("snapshot"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (snap) => (
        <ItemLines
          lead={(
            <Link
              ref={registerSnapshotTrigger(snap.id)}
              href={iso27001Href({ ...route, section: "risks", snapshot: snap.id })}
              aria-current={route.snapshot === snap.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                event.currentTarget.focus();
                snapshotFocusFallbackRef.current = event.currentTarget;
                onNavigate({ snapshot: snap.id }, { replace: route.snapshot !== null });
              }}
            >
              {snap.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>{t("snapshotRiskCount", { count: snap.riskCount, riskCount: formatCount(snap.riskCount) })}</InlineFact>
              <InlineFact>{snap.hasMethod ? t("includesMethod") : t("noMethodCaptured")}</InlineFact>
            </InlineFacts>
          )}
          body={snap.notes ?? undefined}
        />
      ),
    },
    {
      key: "captured",
      header: t("captured"),
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (snap) => (
        <TightStack>
          <Person person={snap.capturedBy} inline />
          <Text type="supporting" color="secondary">
            <DateText value={snap.capturedOn} />
          </Text>
        </TightStack>
      ),
    },
    {
      key: "actions",
      header: <VisuallyHidden>{t("actions")}</VisuallyHidden>,
      width: pixel(56),
      align: "end",
      renderCell: (snap) => {
        const isExporting = exportingId === snap.id;
        return (
          <RowHoverActions isBusy={isExporting}>
            <MoreMenu
              label={t("actionsFor", { title: snap.title })}
              alignment="end"
              icon={isExporting ? <Spinner size="sm" aria-label={t("exporting")} /> : undefined}
              items={[
                { label: t("inspect"), onClick: () => onNavigate({ snapshot: snap.id }, { replace: route.snapshot !== null }) },
                ...reportFormats.map(([format, name]) => ({
                  label: t("downloadFormat", { name }),
                  isDisabled: exportingId !== null,
                  onClick: () => void handleExportSnapshot(snap.id, format),
                })),
                {
                  label: isExporting ? t("exportProgress") : t("exportJSON"),
                  isDisabled: exportingId !== null,
                  onClick: () => void handleExportSnapshot(snap.id, "json"),
                },
              ]}
            />
          </RowHoverActions>
        );
      },
    },
  ];

  const narrowSnapshotColumns: TableColumn<RiskAssessmentSnapshotHeader>[] = [
    {
      key: "title",
      header: t("snapshot"),
      renderCell: (snap) => (
        <ItemLines
          lead={(
            <Link
              ref={registerSnapshotTrigger(snap.id)}
              href={iso27001Href({ ...route, section: "risks", snapshot: snap.id })}
              aria-current={route.snapshot === snap.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                event.currentTarget.focus();
                snapshotFocusFallbackRef.current = event.currentTarget;
                onNavigate({ snapshot: snap.id }, { replace: route.snapshot !== null });
              }}
            >
              {snap.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact><DateText value={snap.capturedOn} /></InlineFact>
              <InlineFact>{t("snapshotRiskCount", { count: snap.riskCount, riskCount: formatCount(snap.riskCount) })}</InlineFact>
            </InlineFacts>
          )}
        />
      ),
    },
  ];

  type MethodCriterionRow = {
    id: string;
    criterion: string;
    content: ReactNode;
  };

  const methodRows: MethodCriterionRow[] = method ? [
    {
      id: "likelihood",
      criterion: t("likelihoodScale"),
      content: (
        <ProseMeasure>
          <TightStack>
            <Text>{t("lowCriteria", { low: method.likelihoodCriteria.low })}</Text>
            <Text>{t("mediumCriteria", { medium: method.likelihoodCriteria.medium })}</Text>
            <Text>{t("highCriteria", { high: method.likelihoodCriteria.high })}</Text>
          </TightStack>
        </ProseMeasure>
      ),
    },
    {
      id: "impact",
      criterion: t("impactScale"),
      content: (
        <ProseMeasure>
          <TightStack>
            <Text>{t("lowCriteria", { low: method.impactCriteria.low })}</Text>
            <Text>{t("mediumCriteria", { medium: method.impactCriteria.medium })}</Text>
            <Text>{t("highCriteria", { high: method.impactCriteria.high })}</Text>
          </TightStack>
        </ProseMeasure>
      ),
    },
    {
      id: "rating_matrix",
      criterion: t("ratingMatrixAndEvaluationCriteria"),
      content: (
        <ProseMeasure>
          <WrittenText>{method.ratingMatrixNote}</WrittenText>
        </ProseMeasure>
      ),
    },
    {
      id: "acceptance",
      criterion: t("riskAcceptanceCriteria"),
      content: (
        <ProseMeasure>
          <WrittenText>{method.acceptanceCriteria}</WrittenText>
        </ProseMeasure>
      ),
    },
    {
      id: "review_cadence",
      criterion: t("reviewCadence"),
      content: (
        <ProseMeasure>
          <WrittenText>{method.reviewCadenceNote}</WrittenText>
        </ProseMeasure>
      ),
    },
  ] : [];

  const methodColumns: TableColumn<MethodCriterionRow>[] = [
    {
      key: "criterion",
      header: t("criterion"),
      width: pixel(220),
      renderCell: (row) => <Text weight="semibold">{row.criterion}</Text>,
    },
    {
      key: "details",
      header: t("documentedCriteria"),
      width: proportional(3, { minWidth: 260 }),
      renderCell: (row) => row.content,
    },
  ];

  const narrowMethodColumns: TableColumn<MethodCriterionRow>[] = [
    {
      key: "criterion",
      header: t("criterion"),
      renderCell: (row) => <ItemLines lead={row.criterion} body={row.content} />,
    },
  ];

  return (
    <>
      <Region
        title={t("riskAssessmentMethod")}
        description={t("documentedClause612LikelihoodScale")}
        actions={canManageRisk && method ? (
          <Button
            label={t("editMethod")}
            variant="secondary"
            onClick={(event) => {
              event.currentTarget.focus();
              setMethodDrawerOpen(true);
            }}
          />
        ) : undefined}
      >
        {methodQuery.isLoading && !methodQuery.data ? (
          <RegionSkeleton label={t("loadingRiskAssessmentMethod")} rows={2} />
        ) : methodQuery.isError && !methodQuery.data ? (
          <PageFailure
            kind="load"
            title={t("couldNotLoadTheRiskAssessmentMethod")}
            onRetry={() => void methodQuery.refetch()}
          />
        ) : !method ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("documentYourLikelihoodScaleImpactScaleRating")}
          >
            {t("noRiskAssessmentMethodDocumentedYet")}</EmptyState>
        ) : (
          <>
            <Facts placement="page" aria-label={t("riskAssessmentMethodMetadata")}>
              <MetadataListItem label={t("methodTitle")}>{method.title}</MetadataListItem>
              <MetadataListItem label={t("revisionColumn")}>
                <Text hasTabularNumbers>{t("revisionNumberLabel", { revision: formatCount(method.revision) })}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("lastUpdated")}>
                <DateText value={method.updatedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={t("updatedBy")}>
                <Person person={method.updatedBy} inline />
              </MetadataListItem>
            </Facts>

            <RegisterTable<MethodCriterionRow>
              kind="records"
              aria-label={t("riskAssessmentCriteria")}
              data={methodRows}
              idKey="id"
              columns={methodColumns}
              narrowColumns={narrowMethodColumns}
              verticalAlign="top"
              hasHover={false}
            />
          </>
        )}
      </Region>

      <Region
        title={t("frozenRiskAssessmentSnapshots")}
        headingId="iso27001-risk-snapshots-heading"
        isFocusTarget
        description={t("pointInTimeImmutableSnapshotsCapturingThe")}
      >
        {snapshotsQuery.isLoading && !snapshotsQuery.data ? (
          <RegionSkeleton label={t("loadingFrozenRiskAssessmentSnapshots")} rows={3} />
        ) : snapshotsQuery.isError && !snapshotsQuery.data ? (
          <PageFailure
            kind="load"
            title={t("couldNotLoadFrozenRiskAssessmentSnapshots")}
            onRetry={() => void snapshotsQuery.refetch()}
          />
        ) : (
          <RegisterTable<RiskAssessmentSnapshotHeader>
            kind="records"
            aria-label={t("frozenRiskAssessmentSnapshots")}
            data={snapshots}
            idKey="id"
            columns={snapshotColumns}
            narrowColumns={narrowSnapshotColumns}
            emptyState={(
              <EmptyState
                variant="first-use"
                placement="region"
                hint={t("freezeASnapshotToPreserveADated")}
              >
                {t("noFrozenRiskAssessmentSnapshotsYet")}</EmptyState>
            )}
          />
        )}
      </Region>

      <Region
        title={t("liveRiskRegisterSummary")}
        description={t("maintainInherentAndResidualRatingsAnnexA")}
        actions={(
          <ActionLink href={workspaceHref("risk-register")} label={t("openRiskRegister")} />
        )}
      >
        <Facts placement="page" aria-label={t("liveRiskRegisterSummary")}>
          <MetadataListItem label={t("totalRisks")}>
            <Text hasTabularNumbers>{formatCount(riskSummary.totalRisks)}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("untreatedRisks")}>
            <Text hasTabularNumbers>{formatCount(riskSummary.untreatedCount)}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("acceptedWithoutApproval")}>
            <Text hasTabularNumbers>{formatCount(riskSummary.acceptedWithoutApprovalCount)}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("overdueTreatmentItems")}>
            <Text hasTabularNumbers>{formatCount(riskSummary.overdueTreatmentItemCount)}</Text>
          </MetadataListItem>
        </Facts>
      </Region>

      <OverlayPresence value={methodDrawerOpen ? (method ?? "new") : null}>
        {(active) => {
          const activeMethod = typeof active === "string" ? null : active;
          return (
            <RiskMethodDrawer
              access={access}
              existing={activeMethod}
              onSaved={(saved) => {
                setMethodDrawerOpen(false);
                queryClient.setQueryData(riskAssessmentKeys.method(access), { access, method: saved });
                invalidateRiskAssessmentQueries(queryClient, access);
                toast.done(t("riskAssessmentMethodSaved"));
              }}
              onClose={() => setMethodDrawerOpen(false)}
              onAccessChange={onAccessChange}
            />
          );
        }}
      </OverlayPresence>

      <OverlayPresence value={freezeDialogOpen}>
        <FreezeSnapshotDialog
          access={access}
          onCreated={(created) => {
            setFreezeDialogOpen(false);
            queryClient.setQueryData(riskAssessmentKeys.snapshotDetail(access, created.id), {
              access,
              snapshot: created,
            });
            invalidateRiskAssessmentQueries(queryClient, access);
            onNavigate({ snapshot: created.id }, { replace: route.snapshot !== null });
            toast.done(t("riskAssessmentSnapshotFrozen"));
          }}
          onClose={() => setFreezeDialogOpen(false)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={route.snapshot || null}>
        {(activeSnapshotId) => (
          <RiskSnapshotDrawer
            key={activeSnapshotId}
            access={access}
            snapshotId={activeSnapshotId}
            exporting={exportingId === activeSnapshotId}
            returnFocusFallbackRef={snapshotFocusFallbackRef}
            onExport={(id, format) => void handleExportSnapshot(id, format)}
            onClose={() => onNavigate({ snapshot: null }, { unwindPeek: true })}
          />
        )}
      </OverlayPresence>
      {incompletePdf.dialog}
    </>
  );
}
