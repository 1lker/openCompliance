import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Layout, LayoutContent } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { isProgramRecordId } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { PageHeader, PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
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

function canPauseForVerification(request: DataSubjectRequestDetail): boolean {
  return (
    !request.clockPaused
    && request.identityVerificationStatus !== "verified"
    && request.identityVerificationStatus !== "not_needed"
  );
}

/** Astryx `detail-page` capped mixed-content frame (960 px column, zero extra inset). */
function DetailFrame({ children }: { children: ReactNode }) {
  return (
    <Layout
      height="auto"
      contentWidth={960}
      padding={0}
      content={(
        <LayoutContent padding={0} isScrollable={false}>
          <VStack gap={6}>{children}</VStack>
        </LayoutContent>
      )}
    />
  );
}

export type DataSubjectRequestDetailPageProps = {
  access: WorkspaceAccess;
  requestId: string;
  backHref: string;
  onBack: () => void;
  onAccessChange: (error?: ApiError) => void;
  onChanged?: (detail: DataSubjectRequestDetail) => void;
};

/**
 * Full record page for a single data subject request (Astryx `detail-page` with `table-page`
 * unframed facts strip inside a 960 px mixed-content column; DESIGN.md Pattern 1).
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
          if (!isPlainLinkClick(event)) return;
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
      <DetailFrame>
        {crumbs}
        <EmptyState
          headingLevel={1}
          title="Request not found"
          description="It may not exist in this workspace, or it may not be shared with your engagement."
          actions={(
            <Button
              label="Back to data subject requests"
              variant="secondary"
              href={backHref}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                onBack();
              }}
            />
          )}
        />
      </DetailFrame>
    );
  }

  if (!detailResponse || !request) {
    return (
      <DetailFrame>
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
            <VStack gap={6}>
              <Skeleton width="45%" height="var(--spacing-10)" />
              <Skeleton width="100%" height="var(--spacing-12)" />
              <Divider />
              <Skeleton width="100%" height="var(--spacing-12)" />
              <Divider />
              <Skeleton width="100%" height="var(--spacing-12)" />
            </VStack>
          )}
        </VStack>
      </DetailFrame>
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
        ...(canPauseForVerification(request)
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
    <DetailFrame>
      <VStack gap={2}>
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
      </VStack>

      {query.isError && (
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>This data subject request could not be refreshed.</Heading>}
          description="Showing the last loaded record."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />}
        />
      )}

      <MetadataList
        columns="multi"
        orientation="vertical"
        label={{ position: "top" }}
        aria-label="Request summary facts"
      >
        <MetadataListItem label="Status">
          <DsrQueueStateText state={request.queueState} clockPaused={request.clockPaused} />
        </MetadataListItem>
        <MetadataListItem label="Request type">
          <Text>{formatRightTypes(request.requestTypes)}</Text>
        </MetadataListItem>
        <MetadataListItem label="Statutory deadline">
          <DsrDeadlineText request={request} />
        </MetadataListItem>
        <MetadataListItem label="Identity verification">
          <DsrVerificationText
            status={request.identityVerificationStatus}
            detail={request.identityVerifiedOn ? <DateText value={request.identityVerifiedOn} /> : undefined}
          />
        </MetadataListItem>
        <MetadataListItem label="Owner">
          <Person person={request.owner} />
        </MetadataListItem>
      </MetadataList>

      <Divider />

      <DsrDetailDeadlineSection
        request={request}
        canManage={canManage}
        narrow={narrow}
        onPauseClock={() => setDialog("pause")}
        onResumeClock={() => setDialog("resume")}
        onExtendDeadline={() => setDialog("extend")}
      />

      <Divider />

      <DsrDetailRequesterSection
        request={request}
        canReadRequesterDetails={canReadRequesterDetails}
        canManage={canManage}
        narrow={narrow}
        onVerifyIdentity={() => setDialog("identity")}
      />

      <Divider />

      <DsrDetailWorkflowSection
        access={access}
        request={request}
        canManage={canManage}
        narrow={narrow}
        onSaved={handleSaved}
        onAccessChange={onAccessChange}
      />

      <Divider />

      <DsrDetailOutcomeSection
        request={request}
        canManage={canManage}
        narrow={narrow}
        showHeadingAction={primary !== "response"}
        onRecordResponse={() => setDialog("response")}
      />

      <Divider />

      <DsrDetailRetentionSection
        key={request.id}
        access={access}
        request={request}
        settings={settings}
        onAccessChange={onAccessChange}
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
    </DetailFrame>
  );
}
