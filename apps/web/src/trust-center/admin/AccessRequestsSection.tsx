import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../../ui/DateText";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { DividerRows, InlineFact, InlineFacts, ItemLines, PageFailure, RowWithAction } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { LifecycleText } from "../../ui/status/LifecycleText";
import { WrittenText } from "../../ui/WrittenText";
import { ndaRecordPath } from "../transport";
import type { TrustCenterAccessRequest } from "../types";

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function RequestDetails({ request }: { request: TrustCenterAccessRequest }) {
  const titles = request.documents.map((doc) => doc.title).join(", ");
  return (
    <>
      <Text color="secondary">Asked for {titles}</Text>
      {request.purpose && <WrittenText color="secondary">{request.purpose}</WrittenText>}
      {(request.status === "approved" || request.status === "expired" || request.status === "revoked") && (
        <InlineFacts>
          {request.autoApprovedDomain && (
            <InlineFact>Approved on arrival for <bdi>{request.autoApprovedDomain}</bdi></InlineFact>
          )}
          {request.ndaExemptMatch && (
            <InlineFact>Agreement skipped for <bdi>{request.ndaExemptMatch}</bdi></InlineFact>
          )}
          {request.ndaVersion !== null && (
            <InlineFact>
              {request.ndaAcceptedAt
                ? <>Agreement accepted <DateText value={request.ndaAcceptedAt} /></>
                : "Agreement not accepted yet"}
            </InlineFact>
          )}
          {request.ndaRecordAvailable && (
            <InlineFact>
              <Link
                href={ndaRecordPath(request.id)}
                download
                aria-label={`Download the agreement ${request.requesterName} signed`}
              >
                Signed agreement
              </Link>
            </InlineFact>
          )}
          <InlineFact>
            {plural(request.downloadCount, "download")}
            {request.lastDownloadedAt && <>, last <DateText value={request.lastDownloadedAt} /></>}
          </InlineFact>
        </InlineFacts>
      )}
    </>
  );
}

/**
 * DESIGN.md pattern 18 (Region with rows) and pattern 11 (decisions in a MoreMenu, each confirmed
 * in a dialog): visitors' requests for documents shared on request, waiting ones first.
 */
export default function AccessRequestsSection({
  requests,
  status,
  hasOnRequestDocuments,
  busy,
  onRetry,
  onApprove,
  onDecline,
  onNewLink,
  onRevoke,
}: {
  requests: readonly TrustCenterAccessRequest[] | undefined;
  status: "loading" | "ready" | "error";
  hasOnRequestDocuments: boolean;
  busy: boolean;
  onRetry: () => void;
  onApprove: (request: TrustCenterAccessRequest) => void;
  onDecline: (request: TrustCenterAccessRequest) => void;
  onNewLink: (request: TrustCenterAccessRequest) => void;
  onRevoke: (request: TrustCenterAccessRequest) => void;
}) {
  const pending = requests?.filter((request) => request.status === "pending").length ?? 0;
  return (
    <Region
      title="Access requests"
      meta={pending > 0 ? `${pending} waiting` : undefined}
      description="Visitors ask for documents shared on request. An approval sends them a private link that ends on its own."
    >
      {status === "loading" && !requests ? (
        <RegionSkeleton label="Loading access requests" rows={2} />
      ) : status === "error" && !requests ? (
        <PageFailure kind="load" headingLevel={3} title="Could not load access requests" onRetry={onRetry} />
      ) : !requests || requests.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No requests yet"
          description={hasOnRequestDocuments
            ? "Requests from visitors appear here."
            : "Publish a document as “On request” to let visitors ask for it."}
        />
      ) : (
        <DividerRows as="ul" aria-label="Access requests">
          {requests.map((request) => (
            <RowWithAction
              key={request.id}
              summary={(
                <ItemLines
                  lead={<Text weight="semibold"><bdi>{request.requesterName}</bdi>, <bdi>{request.organisation}</bdi></Text>}
                  supporting={(
                    <InlineFacts>
                      <InlineFact>
                        <LifecycleText
                          kind="trust_center_access"
                          state={request.status}
                          detail={request.status === "approved" && request.expiresAt
                            ? <>until <DateText value={request.expiresAt} /></>
                            : undefined}
                        />
                      </InlineFact>
                      <InlineFact><bdi>{request.requesterEmail}</bdi></InlineFact>
                      <InlineFact>Asked <DateText value={request.requestedAt} /></InlineFact>
                    </InlineFacts>
                  )}
                  body={<RequestDetails request={request} />}
                />
              )}
              action={request.status === "pending" ? (
                <>
                  <Button
                    label="Approve"
                    variant="secondary"
                    isDisabled={busy}
                    aria-label={`Approve request from ${request.requesterName}`}
                    onClick={() => onApprove(request)}
                  />
                  <MoreMenu
                    label={`More actions for ${request.requesterName}`}
                    alignment="end"
                    items={[{ label: "Decline", variant: "destructive", isDisabled: busy, onClick: () => onDecline(request) }]}
                  />
                </>
              ) : request.status === "approved" ? (
                <MoreMenu
                  label={`Actions for ${request.requesterName}`}
                  alignment="end"
                  items={[
                    { label: "New link", isDisabled: busy, onClick: () => onNewLink(request) },
                    { label: "Revoke access", variant: "destructive", isDisabled: busy, onClick: () => onRevoke(request) },
                  ]}
                />
              ) : undefined}
            />
          ))}
        </DividerRows>
      )}
    </Region>
  );
}
