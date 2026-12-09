import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import {
  Actions,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  ProseMeasure,
  Region,
  RegisterTable,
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
  triggerFileDownload,
  type Iso27001RiskSummary,
  type RiskAssessmentSnapshot,
  type RiskAssessmentSnapshotHeader,
} from "./transport";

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
  const [title, setTitle] = useState(`ISO 27001 Risk Assessment Snapshot (${formatDate(todayUtcDate())})`);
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
      setError("Could not freeze the risk assessment snapshot. Try again.");
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title="Freeze risk assessment snapshot"
      subtitle="Captures an immutable dated copy of the risk assessment method and every live risk."
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Freeze snapshot"
      isSubmitting={busy}
      error={error || undefined}
      disabledReason={
        titleTooLong
          ? `Keep the title within ${TITLE_MAX} characters.`
          : notesTooLong
            ? `Keep notes within ${TEXT_MAX} characters.`
            : undefined
      }
    >
      <Text color="secondary">
        Later edits to live risks, treatment plan items, acceptances, or the assessment method will not alter this
        frozen snapshot.
      </Text>
      <TextInput
        label="Snapshot title"
        value={title}
        onChange={(value) => {
          setTitle(value);
          requestIdRef.current = createRequestId("risk-snap");
          setError("");
        }}
        isDisabled={busy}
        status={
          submitted && titleMissing
            ? { type: "error", message: "Enter a snapshot title." }
            : titleTooLong
              ? { type: "error", message: `Keep the title within ${TITLE_MAX} characters.` }
              : undefined
        }
      />
      <TextArea
        label="Notes"
        description="Optional context such as audit cycle or scope covered."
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
        status={notesTooLong ? { type: "error", message: `Keep notes within ${TEXT_MAX} characters.` } : undefined}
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
  onClearExternalRequests,
  onNavigate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: Iso27001Route;
  riskSummary: Iso27001RiskSummary;
  canManageRisk: boolean;
  freezeRequested: boolean;
  onClearExternalRequests: () => void;
  onNavigate: (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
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

  const methodQuery = useQuery(riskAssessmentMethodQuery(access, true));
  const snapshotsQuery = useQuery(riskAssessmentSnapshotsQuery(access, true));

  useEffect(() => {
    if (freezeRequested) {
      setFreezeDialogOpen(true);
      onClearExternalRequests();
    }
  }, [freezeRequested, onClearExternalRequests]);

  useEffect(() => {
    const err = methodQuery.error ?? snapshotsQuery.error;
    if (isAuthError(err)) {
      onAccessChange(err);
    }
  }, [methodQuery.error, snapshotsQuery.error, onAccessChange]);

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

  async function handleExportSnapshot(id: string) {
    if (exportingId) return;
    exportControllerRef.current?.abort();
    const controller = new AbortController();
    exportControllerRef.current = controller;
    setExportingId(id);
    try {
      const downloaded = await exportRiskAssessmentSnapshot(access, id, controller.signal);
      if (controller.signal.aborted) return;
      triggerFileDownload(downloaded.blob, downloaded.filename);
      toast.done("Risk assessment snapshot exported.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      toast.failed("Could not export the risk assessment snapshot.");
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
      header: "Snapshot",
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
              <InlineFact>{snap.riskCount} {snap.riskCount === 1 ? "risk" : "risks"}</InlineFact>
              <InlineFact>{snap.hasMethod ? "Includes method" : "No method captured"}</InlineFact>
            </InlineFacts>
          )}
          body={snap.notes ?? undefined}
        />
      ),
    },
    {
      key: "captured",
      header: "Captured",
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
      header: "Actions",
      width: proportional(1.3, { minWidth: 0 }),
      renderCell: (snap) => (
        <Actions>
          <Button
            label="Inspect"
            variant="ghost"
            onClick={(event) => {
              event.currentTarget.focus();
              snapshotFocusFallbackRef.current = event.currentTarget;
              onNavigate({ snapshot: snap.id }, { replace: route.snapshot !== null });
            }}
          />
          <Button
            label="Export JSON"
            variant="ghost"
            isLoading={exportingId === snap.id}
            onClick={() => void handleExportSnapshot(snap.id)}
          />
        </Actions>
      ),
    },
  ];

  const narrowSnapshotColumns: TableColumn<RiskAssessmentSnapshotHeader>[] = [
    {
      key: "title",
      header: "Snapshot",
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
              <InlineFact>{snap.riskCount} {snap.riskCount === 1 ? "risk" : "risks"}</InlineFact>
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
      criterion: "Likelihood scale",
      content: (
        <ProseMeasure>
          <TightStack>
            <Text>Low: {method.likelihoodCriteria.low}</Text>
            <Text>Medium: {method.likelihoodCriteria.medium}</Text>
            <Text>High: {method.likelihoodCriteria.high}</Text>
          </TightStack>
        </ProseMeasure>
      ),
    },
    {
      id: "impact",
      criterion: "Impact scale",
      content: (
        <ProseMeasure>
          <TightStack>
            <Text>Low: {method.impactCriteria.low}</Text>
            <Text>Medium: {method.impactCriteria.medium}</Text>
            <Text>High: {method.impactCriteria.high}</Text>
          </TightStack>
        </ProseMeasure>
      ),
    },
    {
      id: "rating_matrix",
      criterion: "Rating matrix and evaluation criteria",
      content: (
        <ProseMeasure>
          <WrittenText>{method.ratingMatrixNote}</WrittenText>
        </ProseMeasure>
      ),
    },
    {
      id: "acceptance",
      criterion: "Risk acceptance criteria",
      content: (
        <ProseMeasure>
          <WrittenText>{method.acceptanceCriteria}</WrittenText>
        </ProseMeasure>
      ),
    },
    {
      id: "review_cadence",
      criterion: "Review cadence",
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
      header: "Criterion",
      width: pixel(220),
      renderCell: (row) => <Text weight="semibold">{row.criterion}</Text>,
    },
    {
      key: "details",
      header: "Documented criteria",
      width: proportional(3, { minWidth: 260 }),
      renderCell: (row) => row.content,
    },
  ];

  const narrowMethodColumns: TableColumn<MethodCriterionRow>[] = [
    {
      key: "criterion",
      header: "Criterion",
      renderCell: (row) => <ItemLines lead={row.criterion} body={row.content} />,
    },
  ];

  return (
    <>
      <Region
        title="Risk assessment method"
        description="Documented Clause 6.1.2 likelihood scale, impact scale, rating criteria, risk acceptance criteria, and review cadence."
        actions={canManageRisk ? (
          <Button
            label={method ? "Edit method" : "Document method"}
            variant="secondary"
            onClick={(event) => {
              event.currentTarget.focus();
              setMethodDrawerOpen(true);
            }}
          />
        ) : undefined}
      >
        {methodQuery.isLoading && !methodQuery.data ? (
          <RegionSkeleton label="Loading risk assessment method" rows={2} />
        ) : methodQuery.isError && !methodQuery.data ? (
          <Banner
            status="error"
            role="alert"
            title="Could not load the risk assessment method"
            endContent={<Button label="Retry" variant="secondary" onClick={() => void methodQuery.refetch()} />}
          />
        ) : !method ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No risk assessment method documented yet"
            description="Document your likelihood scale, impact scale, rating matrix, and acceptance criteria so every risk assessment follows consistent criteria."
            actions={canManageRisk ? (
              <Button
                label="Document method"
                variant="secondary"
                onClick={(event) => {
                  event.currentTarget.focus();
                  setMethodDrawerOpen(true);
                }}
              />
            ) : undefined}
          />
        ) : (
          <>
            <Facts placement="page" aria-label="Risk assessment method metadata">
              <MetadataListItem label="Method title">{method.title}</MetadataListItem>
              <MetadataListItem label="Revision">
                <Text hasTabularNumbers>Revision {method.revision}</Text>
              </MetadataListItem>
              <MetadataListItem label="Last updated">
                <DateText value={method.updatedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Updated by">
                <Person person={method.updatedBy} inline />
              </MetadataListItem>
            </Facts>

            <RegisterTable<MethodCriterionRow>
              kind="records"
              aria-label="Risk assessment criteria"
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
        title="Frozen risk assessment snapshots"
        headingId="iso27001-risk-snapshots-heading"
        isFocusTarget
        description="Point-in-time immutable snapshots capturing the risk assessment method, inherent and residual ratings, treatments, treatment plan items, linked controls, and acceptances."
      >
        {snapshotsQuery.isLoading && !snapshotsQuery.data ? (
          <RegionSkeleton label="Loading frozen risk assessment snapshots" rows={3} />
        ) : snapshotsQuery.isError && !snapshotsQuery.data ? (
          <Banner
            status="error"
            role="alert"
            title="Could not load frozen risk assessment snapshots"
            endContent={<Button label="Retry" variant="secondary" onClick={() => void snapshotsQuery.refetch()} />}
          />
        ) : (
          <RegisterTable<RiskAssessmentSnapshotHeader>
            kind="records"
            aria-label="Frozen risk assessment snapshots"
            data={snapshots}
            idKey="id"
            columns={snapshotColumns}
            narrowColumns={narrowSnapshotColumns}
            emptyState={(
              <EmptyState
                isCompact
                headingLevel={3}
                title="No frozen risk assessment snapshots yet"
                description="Freeze a snapshot to preserve a dated, verifiable risk assessment unaffected by future live edits."
              />
            )}
          />
        )}
      </Region>

      <Region
        title="Live risk register summary"
        description="Maintain inherent and residual ratings, Annex A references, treatment options, and treatment plan items directly in the Risk register."
        actions={(
          <Link href={workspaceHref("risk-register")} hasUnderline>
            Open risk register
          </Link>
        )}
      >
        <Facts placement="page" aria-label="Live risk register summary">
          <MetadataListItem label="Total risks">
            <Text hasTabularNumbers>{riskSummary.totalRisks}</Text>
          </MetadataListItem>
          <MetadataListItem label="Untreated risks">
            <Text hasTabularNumbers>{riskSummary.untreatedCount}</Text>
          </MetadataListItem>
          <MetadataListItem label="Accepted without approval">
            <Text hasTabularNumbers>{riskSummary.acceptedWithoutApprovalCount}</Text>
          </MetadataListItem>
          <MetadataListItem label="Overdue treatment items">
            <Text hasTabularNumbers>{riskSummary.overdueTreatmentItemCount}</Text>
          </MetadataListItem>
        </Facts>
      </Region>

      <OverlayPresence value={methodDrawerOpen ? (method ?? "new") : null}>
        {(active) => {
          const activeMethod = typeof active === "string" ? null : active;
          return (
            <RiskMethodDrawer
              key={activeMethod?.revision ?? 0}
              access={access}
              existing={activeMethod}
              onSaved={(saved) => {
                setMethodDrawerOpen(false);
                queryClient.setQueryData(riskAssessmentKeys.method(access), { access, method: saved });
                invalidateRiskAssessmentQueries(queryClient, access);
                toast.done("Risk assessment method saved.");
              }}
              onReload={() => void methodQuery.refetch()}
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
            toast.done("Risk assessment snapshot frozen.");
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
            onExport={(id) => void handleExportSnapshot(id)}
            onClose={() => onNavigate({ snapshot: null }, { unwindPeek: true })}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
    </>
  );
}
