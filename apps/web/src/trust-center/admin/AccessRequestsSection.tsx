import { useListSearch } from "../../routes/useListSearch";
import { KEPT_REQUESTS_MAX } from "../../shared/limits";
import { formatCount } from "../../ui/format";
import { useEffect, useRef } from "react";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { DateText } from "../../ui/DateText";
import { EmptyState as SearchEmpty, FilterBar, InlineFact, InlineFacts, InlineRow, ItemLines, PageFailure, RegisterTable, RowWithAction, TightStack } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { TrustStatus } from "../TrustStatus";
import { WrittenText } from "../../ui/WrittenText";
import { ndaRecordPath } from "../transport";
import { ERASED_DETAIL, requesterLabel, type TrustCenterAccessRequest } from "../types";
import { EmptyState as OcEmptyState } from "../../ui/states";

/** A waiting request whose documents were all withdrawn: the server refuses its approval, and a new publication does not bring it back. */
function onlyWithdrawn(request: TrustCenterAccessRequest): boolean {
  return request.status === "pending" && !request.documents.some((doc) => doc.published);
}

/** What was asked for and why: the documents, then the notes about them, then the requester's own words. */
function AskedDocuments({ request, isLabelled }: {
  request: TrustCenterAccessRequest;
  /** Whether the line says "Asked for" itself, because no column heading does. */
  isLabelled?: boolean;
}) {
  const { t } = useTranslation("trust-center");
  // A document withdrawn since no longer opens through this request's link, whatever its status says.
  const titles = request.documents
    .map((doc) => doc.published ? doc.title : t("requests.titleWithdrawn", { title: doc.title }))
    .join(", ");
  const unstamped = request.documents.filter((doc) => doc.unstamped);
  // The line above already names every document, so this one names them only when some of them are stamped.
  const unstampedText = unstamped.length < request.documents.length
    ? t("requests.unstamped", { titles: unstamped.map((doc) => doc.title).join(", ") })
    : t(unstamped.length === 1 ? "requests.unstampedOne" : "requests.unstampedAll");
  return (
    <>
      <Text color={isLabelled ? "secondary" : undefined}>{isLabelled ? t("requests.titles", { titles }) : titles}</Text>
      {unstamped.length > 0 && <Text color="secondary">{unstampedText}</Text>}
      {onlyWithdrawn(request) && <Text>{t("requests.withdrawn")}</Text>}
      {request.purpose && <WrittenText color="secondary">{request.purpose}</WrittenText>}
    </>
  );
}

/** What became of a request: the team's note on a decline, or how it was approved, the agreement and the downloads. */
function GrantFacts({ request }: { request: TrustCenterAccessRequest }) {
  const { t } = useTranslation("trust-center");
  if (request.status === "declined" && request.declineReason) {
    return <WrittenText color="secondary">{t("requests.declineNote", { note: request.declineReason })}</WrittenText>;
  }
  if (request.status !== "approved" && request.status !== "expired" && request.status !== "revoked") return null;
  return (
    <InlineFacts>
      {request.autoApprovedDomain && (
        <InlineFact>
          <Trans t={t} i18nKey="requests.automatic" components={{ value: <bdi>{request.autoApprovedDomain}</bdi> }} />
        </InlineFact>
      )}
      {request.ndaExemptMatch && (
        <InlineFact>
          {request.ndaExemptMatch === ERASED_DETAIL
            ? t("requests.exemptErased")
            : <Trans t={t} i18nKey="requests.exempt" components={{ value: <bdi>{request.ndaExemptMatch}</bdi> }} />}
        </InlineFact>
      )}
      {request.ndaVersion !== null && (
        <InlineFact>
          {request.ndaAcceptedAt
            ? <>{t("requests.accepted")} <DateText value={request.ndaAcceptedAt} /></>
            : t("requests.pending")}
        </InlineFact>
      )}
      {request.ndaRecordAvailable && (
        <InlineFact>
          <Link
            href={ndaRecordPath(request.id)}
            download
            type="supporting"
            aria-label={t(request.requesterErasedAt ? "requests.downloadRecord" : "requests.download", { name: requesterLabel(request) })}
          >
            {t(request.requesterErasedAt ? "requests.record" : "requests.signed")}
          </Link>
        </InlineFact>
      )}
      <InlineFact>
        {t("totals.downloads", { count: request.downloadCount, number: formatCount(request.downloadCount) })}
        {request.lastDownloadedAt && <>{t("requests.last")} <DateText value={request.lastDownloadedAt} /></>}
      </InlineFact>
    </InlineFacts>
  );
}

/**
 * DESIGN.md pattern 18 (Region with a register) and pattern 11 (decisions in a MoreMenu, each confirmed
 * in a dialog): visitors' requests for documents shared on request, waiting ones first.
 */
export default function AccessRequestsSection({
  requests,
  keptCount,
  status,
  refreshFailed,
  hasOnRequestDocuments,
  emailAvailable,
  busy,
  loadedAt,
  onRetry,
  onApprove,
  onDecline,
  onNewLink,
  onRevoke,
  onErase,
  onDeclineWaiting,
}: {
  requests: readonly TrustCenterAccessRequest[] | undefined;
  /** Unconfirmed requests that join the list once the team has decided on others. */
  keptCount: number;
  status: "loading" | "ready" | "error";
  /** The list on screen is older than the last attempt to read it. */
  refreshFailed: boolean;
  hasOnRequestDocuments: boolean;
  /** Whether this server emails a new link to the requester. */
  emailAvailable: boolean;
  busy: boolean;
  loadedAt: string | undefined;
  onRetry: () => void;
  onApprove: (request: TrustCenterAccessRequest) => void;
  onDecline: (request: TrustCenterAccessRequest) => void;
  onNewLink: (request: TrustCenterAccessRequest) => void;
  onRevoke: (request: TrustCenterAccessRequest) => void;
  onErase: (request: TrustCenterAccessRequest) => void;
  /** Declines every waiting request the search shows; `searching` tells that others may be left out. */
  onDeclineWaiting: (requests: readonly TrustCenterAccessRequest[], searching: boolean) => void;
}) {
  const { t } = useTranslation("trust-center");
  const search = useListSearch(t("searchRequests"));
  const visible = requests?.filter((request) => search.matches(request.requesterName, request.organisation,
    request.requesterEmail, request.purpose, ...request.documents.map((doc) => doc.title))) ?? [];
  const pending = requests?.filter((request) => request.status === "pending").length ?? 0;
  const waiting = visible.filter((request) => request.status === "pending");
  const hasMenu = waiting.length > 1;
  const menuUsed = useRef(false);
  const { restoreFocus } = search;
  // The menu goes once it has declined what waited; the keyboard then continues at the search.
  useEffect(() => {
    if (hasMenu || !menuUsed.current) return;
    menuUsed.current = false;
    restoreFocus();
  }, [hasMenu, restoreFocus]);
  const erase = (request: TrustCenterAccessRequest) => ({
    label: t("requests.erase"), variant: "destructive" as const, isDisabled: busy, onClick: () => onErase(request),
  });
  const actions = (request: TrustCenterAccessRequest) => request.status === "pending" ? (
      <>
        <Button
          label={t("requests.approve")}
          variant="secondary"
          isDisabled={busy || onlyWithdrawn(request)}
          aria-label={t("requests.approveFor", { name: requesterLabel(request) })}
          onClick={() => onApprove(request)}
        />
        <MoreMenu
          label={t("requests.more", { name: requesterLabel(request) })}
          alignment="end"
          items={[
            { label: t("requests.decline"), variant: "destructive", isDisabled: busy, onClick: () => onDecline(request) },
            erase(request),
          ]}
        />
      </>
    ) : request.status === "approved" ? (
      <MoreMenu
        label={t("requests.actions", { name: requesterLabel(request) })}
        alignment="end"
        items={[
          { label: t(emailAvailable ? "requests.newLinkEmail" : "requests.newLink"), isDisabled: busy, onClick: () => onNewLink(request) },
          { label: t("requests.revoke"), variant: "destructive", isDisabled: busy, onClick: () => onRevoke(request) },
          erase(request),
        ]}
      />
    ) : request.requesterErasedAt ? undefined : (
      <MoreMenu
        label={t("requests.actions", { name: requesterLabel(request) })}
        alignment="end"
        items={[erase(request)]}
      />
    );
  const requester = (request: TrustCenterAccessRequest) => request.requesterName ?? t("requests.erased");
  const state = (request: TrustCenterAccessRequest) => (
    <TrustStatus
      kind="trust_center_access"
      state={request.status}
      detail={request.status === "approved" && request.expiresAt
        ? <>{t("requests.until")} <DateText value={request.expiresAt} /></>
        : undefined}
    />
  );
  const columns: TableColumn<TrustCenterAccessRequest>[] = [
    {
      key: "requester",
      header: t("requests.columnRequester"),
      width: proportional(1.2),
      renderCell: (request) => (
        <ItemLines
          lead={<Text weight="semibold"><bdi>{requester(request)}</bdi></Text>}
          supporting={(
            <InlineFacts>
              <InlineFact><bdi>{request.organisation}</bdi></InlineFact>
              {request.requesterEmail && <InlineFact><bdi>{request.requesterEmail}</bdi></InlineFact>}
              {request.status === "pending" && !request.emailConfirmedAt && <InlineFact>{t("requests.unconfirmed")}</InlineFact>}
            </InlineFacts>
          )}
        />
      ),
    },
    {
      key: "documents",
      header: t("requests.columnDocuments"),
      width: proportional(1.6),
      renderCell: (request) => <TightStack><AskedDocuments request={request} /></TightStack>,
    },
    {
      key: "access",
      header: t("requests.columnAccess"),
      width: proportional(1.2),
      renderCell: (request) => <TightStack>{state(request)}<GrantFacts request={request} /></TightStack>,
    },
    { key: "asked", header: t("requests.asked"), width: pixel(128), renderCell: (request) => <DateText value={request.requestedAt} /> },
    { key: "actions", header: <VisuallyHidden>{t("requests.columnActions")}</VisuallyHidden>, width: pixel(184), align: "end", renderCell: (request) => <InlineRow justify="end">{actions(request)}</InlineRow> },
  ];
  const narrowColumns: TableColumn<TrustCenterAccessRequest>[] = [{
    key: "requester",
    header: t("requests.columnRequester"),
    width: proportional(1),
    renderCell: (request) => (
      <RowWithAction
        summary={(
          <ItemLines
            lead={(
              // Marks the title, so that a tap on the row does not press the row's first button, which is Approve.
              <Text weight="semibold" data-oc-row-title=""><bdi>{requester(request)}</bdi>, <bdi>{request.organisation}</bdi></Text>
            )}
            supporting={(
              <InlineFacts>
                <InlineFact>{state(request)}</InlineFact>
                {request.requesterEmail && <InlineFact><bdi>{request.requesterEmail}</bdi></InlineFact>}
                {request.status === "pending" && !request.emailConfirmedAt && <InlineFact>{t("requests.unconfirmed")}</InlineFact>}
                <InlineFact>{t("requests.asked")} <DateText value={request.requestedAt} /></InlineFact>
              </InlineFacts>
            )}
            body={<><AskedDocuments request={request} isLabelled /><GrantFacts request={request} /></>}
          />
        )}
        action={actions(request)}
      />
    ),
  }];
  // The tab above already says how many wait.
  const declineAll = hasMenu ? (
    <MoreMenu
      label={t("requests.moreAll")}
      alignment="end"
      items={[{
        label: t("requests.declineWaiting", { count: waiting.length, number: formatCount(waiting.length) }),
        variant: "destructive",
        isDisabled: busy,
        onClick: () => { menuUsed.current = true; onDeclineWaiting(waiting, waiting.length < pending); },
      }]}
    />
  ) : undefined;
  return (
    <Region
      title={t("requests.title")}
      isTitleHidden
    >
      {refreshFailed && (
        <PageFailure kind="refresh" headingLevel={3} title={t("requests.refreshFailed")} loadedAt={loadedAt} onRetry={onRetry} />
      )}
      {(requests?.length || search.q) ? <FilterBar committedSearch={search.q} endContent={declineAll}>{search.input}</FilterBar> : null}
      {keptCount > 0 && <Text color="secondary">{t(keptCount < KEPT_REQUESTS_MAX ? "requests.kept" : "requests.keptFull", { count: keptCount, number: formatCount(keptCount) })}</Text>}
      {requests?.length && !visible.length ? (
        <SearchEmpty variant="no-results" />
      ) : status === "loading" && !requests ? (
        <RegionSkeleton label={t("requests.loading")} rows={2} />
      ) : status === "error" && !requests ? (
        <PageFailure kind="load" headingLevel={3} title={t("requests.failed")} onRetry={onRetry} />
      ) : !requests || requests.length === 0 ? (
        <OcEmptyState variant="first-use" headingLevel={3}
          hint={hasOnRequestDocuments
            ? t("requests.hint")
            : t("requests.publish")}>
          {t("requests.empty")}
        </OcEmptyState>
      ) : (
        <RegisterTable
          kind="records"
          aria-label={t("requests.title")}
          data={visible}
          idKey="id"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
          isOneColumnList
        />
      )}
    </Region>
  );
}
