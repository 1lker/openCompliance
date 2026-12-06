import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { isProgramRecordId } from "../program-scope/transport";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { PageHeader, PageHeaderMenu } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { DsrApiError, dsrKeys, getDataSubjectRequest } from "./api";
import {
  AnonymiseRequestDialog,
  ChangeOwnerDialog,
  ExtendDeadlineDialog,
  PauseClockDialog,
  RecordOutcomeDialog,
  ResumeClockDialog,
  VerifyIdentityDialog,
} from "./DsrActionDialogs";
import { DsrDetailDeadlineSection } from "./DsrDetailDeadlineSection";
import { DsrDetailOutcomeSection } from "./DsrDetailOutcomeSection";
import { DsrDetailRequesterSection } from "./DsrDetailRequesterSection";
import { DsrDetailRetentionSection } from "./DsrDetailRetentionSection";
import { DsrDetailWorkflowSection } from "./DsrDetailWorkflowSection";
import { DsrFormDrawer } from "./DsrFormDrawer";
import { DsrDeadlineText, DsrQueueStateText, DsrVerificationText } from "./DsrStatus";
import { dsrDisplayTitle, formatRightTypes, isDsrClosed } from "./format";
import type { DataSubjectRequestDetail, DataSubjectRequestDetailResponse } from "./types";

type ActiveDialog = "identity" | "pause" | "resume" | "extend" | "response" | "owner" | "anonymise" | null;
type PrimaryActionKind = "resume" | "identity" | "response" | null;

function primaryActionFor(request: DataSubjectRequestDetail, canManage: boolean): PrimaryActionKind {
  if (!canManage || isDsrClosed(request)) return null;
  if (request.clockPaused) return "resume";
  if (request.identityVerificationStatus === "pending" || request.identityVerificationStatus === "requested") {
    return "identity";
  }
  return "response";
}

const PRIMARY_LABELS: Record<Exclude<PrimaryActionKind, null>, string> = {
  resume: "Resume clock",
  identity: "Verify identity",
  response: "Record response",
};

export type DataSubjectRequestDetailPageProps = {
  access: WorkspaceAccess;
  requestId: string;
  backHref: string;
  onBack: () => void;
  onAccessChange: (error?: ApiError) => void;
  onChanged?: (detail: DataSubjectRequestDetail) => void;
};

/**
 * Full record page for a single data subject request (DESIGN.md Pattern 1 / DESIGN-GATE checks 1–14).
 * Reading order: Breadcrumbs -> PageHeader -> Facts strip (Panel + MetadataList <= 5 items) ->
 * 5 sections (Deadline & clock, Requester & identity, Workflow & Art. 19, Outcome & response, Retention & audit trail).
 */
export function DataSubjectRequestDetailPage({
  access,
  requestId,
  backHref,
  onBack,
  onAccessChange,
  onChanged,
}: DataSubjectRequestDetailPageProps) {
  const validId = isProgramRecordId(requestId);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const narrow = useIsNarrow();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [dialog, setDialog] = useState<ActiveDialog>(null);
  const [editing, setEditing] = useState(false);

  const query = useQuery({
    queryKey: dsrKeys.detail(access, requestId),
    queryFn: ({ signal }) => getDataSubjectRequest(requestId, signal),
    enabled: validId,
  });

  const detailResponse = query.data;
  const request = detailResponse?.request;
  const loadedId = request?.id;
  useRecordTitle(request?.requesterRef);

  useEffect(() => {
    if (loadedId) headingRef.current?.focus();
  }, [loadedId]);

  useEffect(() => {
    if (query.error instanceof DsrApiError && (query.error.status === 401 || query.error.status === 403)) {
      onAccessChange(query.error);
    }
  }, [query.error, onAccessChange]);

  const crumbs = (
    <Breadcrumbs label="Data subject request navigation">
      <BreadcrumbItem
        href={backHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        Data subject requests
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{request?.requesterRef ?? "Request"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  const isMissing = !validId
    || (query.error instanceof DsrApiError && (query.error.status === 404 || query.error.status === 400));

  if (isMissing) {
    return (
      <VStack gap={4}>
        {crumbs}
        <EmptyState
          headingLevel={1}
          title="Request not found"
          description="It may not exist in this workspace, or it may not be shared with your engagement."
          actions={<Button label="Back to data subject requests" variant="secondary" onClick={onBack} />}
        />
      </VStack>
    );
  }

  if (!detailResponse || !request) {
    return (
      <VStack gap={4} aria-busy={query.isLoading ? "true" : undefined} aria-label="Loading data subject request">
        {crumbs}
        {query.isError ? (
          <Banner
            status="error"
            role="alert"
            title={<Heading level={2}>This data subject request could not be loaded.</Heading>}
            endContent={<Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />}
          />
        ) : (
          <VStack gap={4}>
            <Skeleton height={40} width="45%" />
            <Skeleton height={88} />
            <Skeleton height={180} />
            <Skeleton height={180} />
          </VStack>
        )}
      </VStack>
    );
  }

  const { canManage, canReadRequesterDetails, settings } = detailResponse;
  const closed = isDsrClosed(request);
  const primary = primaryActionFor(request, canManage);

  function handleSaved(updated: DataSubjectRequestDetail, message: string) {
    setDialog(null);
    setEditing(false);
    queryClient.setQueryData<DataSubjectRequestDetailResponse>(
      dsrKeys.detail(access, requestId),
      (current) => (current ? { ...current, request: updated } : undefined),
    );
    void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
    toast.done(message);
    onChanged?.(updated);
  }

  const menuItems = canManage
    ? !closed
      ? [
        { label: "Edit request", onClick: () => setEditing(true) },
        { label: "Change owner", onClick: () => setDialog("owner") },
        ...(primary !== "identity"
          ? [{ label: "Update identity verification", onClick: () => setDialog("identity") }]
          : []),
        ...(!request.clockPaused
          ? [{ label: "Pause clock for ID wait", onClick: () => setDialog("pause") }]
          : []),
        ...(!request.extensionApplied
          ? [{ label: "Extend deadline", onClick: () => setDialog("extend") }]
          : []),
        ...(primary !== "response" && !request.clockPaused
          ? [{ label: "Record response", onClick: () => setDialog("response") }]
          : []),
      ]
      : !request.anonymisedAt
        ? [{ label: "Anonymise requester details", variant: "destructive" as const, onClick: () => setDialog("anonymise") }]
        : []
    : [];

  const description = request.summary.trim()
    || `Data subject request received ${formatDate(request.receivedOn)}.`;

  return (
    <VStack gap={5}>
      {crumbs}

      <PageHeader
        title={dsrDisplayTitle(request)}
        description={description}
        headingRef={headingRef}
        primaryAction={primary ? (
          <Button
            label={PRIMARY_LABELS[primary]}
            variant="primary"
            onClick={() => setDialog(primary)}
          />
        ) : undefined}
        secondaryActions={menuItems.length > 0 ? (
          <PageHeaderMenu
            label={`More actions for ${request.requesterRef}`}
            items={menuItems}
          />
        ) : undefined}
      />

      {query.isError && (
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>This data subject request could not be refreshed.</Heading>}
          description="Showing the last loaded record."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />}
        />
      )}

      <Panel>
        <MetadataList
          orientation={narrow ? "vertical" : "horizontal"}
          columns={narrow ? undefined : "multi"}
          label={narrow ? { position: "top" } : undefined}
        >
          <MetadataListItem label="Status">
            <DsrQueueStateText state={request.queueState} clockPaused={request.clockPaused} />
          </MetadataListItem>
          <MetadataListItem label="Request type">
            <Text type="body">{formatRightTypes(request.requestTypes)}</Text>
          </MetadataListItem>
          <MetadataListItem label="Statutory deadline">
            <DsrDeadlineText request={request} />
          </MetadataListItem>
          <MetadataListItem label="Identity verification">
            <DsrVerificationText status={request.identityVerificationStatus} />
          </MetadataListItem>
          <MetadataListItem label="Owner">
            <Person person={request.owner} />
          </MetadataListItem>
        </MetadataList>
      </Panel>

      <DsrDetailDeadlineSection
        request={request}
        canManage={canManage}
        narrow={narrow}
        onPauseClock={() => setDialog("pause")}
        onResumeClock={() => setDialog("resume")}
        onExtendDeadline={() => setDialog("extend")}
      />

      <DsrDetailRequesterSection
        request={request}
        canReadRequesterDetails={canReadRequesterDetails}
        canManage={canManage}
        narrow={narrow}
        onVerifyIdentity={() => setDialog("identity")}
      />

      <DsrDetailWorkflowSection
        access={access}
        request={request}
        canManage={canManage}
        narrow={narrow}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <DsrDetailOutcomeSection
        request={request}
        canManage={canManage}
        narrow={narrow}
        showHeadingAction={primary !== "response"}
        onRecordResponse={() => setDialog("response")}
      />

      <DsrDetailRetentionSection
        request={request}
        settings={settings}
        narrow={narrow}
      />

      <DsrFormDrawer
        access={access}
        request={request}
        canReadRequesterDetails={canReadRequesterDetails}
        isOpen={editing}
        onClose={() => setEditing(false)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <VerifyIdentityDialog
        access={access}
        request={request}
        isOpen={dialog === "identity"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <PauseClockDialog
        access={access}
        request={request}
        isOpen={dialog === "pause"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <ResumeClockDialog
        access={access}
        request={request}
        isOpen={dialog === "resume"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <ExtendDeadlineDialog
        access={access}
        request={request}
        isOpen={dialog === "extend"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <RecordOutcomeDialog
        access={access}
        request={request}
        isOpen={dialog === "response"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <ChangeOwnerDialog
        access={access}
        request={request}
        isOpen={dialog === "owner"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <AnonymiseRequestDialog
        access={access}
        request={request}
        isOpen={dialog === "anonymise"}
        onClose={() => setDialog(null)}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />
    </VStack>
  );
}
