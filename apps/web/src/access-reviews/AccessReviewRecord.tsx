import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, InlineFacts, Page, PageFailure, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, personFact, UNNAMED_PERSON_LABEL } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reviewState } from "./AccessReviewList";
import { DecideAccountDialog, RecordCompletionDialog } from "./AccountDialogs";
import { accessReviewKeys, accessReviewQuery, rememberAccessReview } from "./queries";
import { accessReviewsHref } from "./route";
import { StatusMark } from "../ui/status/StatusMark";
import { Mark } from "../ui/marks/Mark";
import { systemLabel } from "./systems";
import { exportAccessReview, signOffAccessReview, type AccessReviewAccount, type AccessReviewDetail } from "./transport";

type AccountTab = "to_decide" | "revoked" | "changed" | "kept";
type Opened = { kind: "decide" | "completion"; account: AccessReviewAccount } | { kind: "sign_off" } | null;

function inTab(account: AccessReviewAccount, tab: AccountTab): boolean {
  if (tab === "to_decide") return account.state === "to_decide";
  if (tab === "changed") return account.state === "changed";
  if (tab === "kept") return account.state === "kept";
  return account.state === "removal_open" || account.state === "removed";
}

function tabLabel(label: string, count: number): string {
  return count > 0 ? `${label} ${count}` : label;
}

/**
 * How the review names an account: a workspace member by their name (never their member ID), an account from
 * a pasted list by its login, with the name the list gave it.
 */
function accountLabel(review: AccessReviewDetail["review"], account: AccessReviewAccount): string {
  if (review.source === "workspace_members") return account.displayName ?? UNNAMED_PERSON_LABEL;
  return account.displayName ? `${account.displayName} (${account.account})` : account.account;
}

/** At most three short facts per row: who the account is, then what happened to it. */
function accountFacts(account: AccessReviewAccount, byName: boolean) {
  const who = !byName && account.displayName ? <bdi>{account.displayName}</bdi> : account.role && <bdi>{account.role}</bdi>;
  const decided = account.decidedBy && account.decidedAt
    && <>{personFact(account.decidedBy)}, <DateText value={account.decidedAt} /></>;
  if (account.state === "to_decide") {
    return [who, !byName && account.displayName && account.role && <bdi>{account.role}</bdi>, account.own && "Your account"];
  }
  if (account.changedOn) return [who, <>Changed <DateText value={account.changedOn} /></>,
    account.changeReference && <bdi>{account.changeReference}</bdi>, account.changeRecordedBy && personFact(account.changeRecordedBy)];
  if (account.state === "kept" || account.state === "changed") return [who, account.reason && <bdi>{account.reason}</bdi>, decided];
  if (account.state === "removal_open") return [who, account.reason && <bdi>{account.reason}</bdi>, decided];
  return [
    who,
    account.removedOn && <>Removed <DateText value={account.removedOn} /></>,
    account.removalReference && <bdi>{account.removalReference}</bdi>,
  ];
}

function emptyTabDescription(tab: AccountTab, ready: boolean, canSignOff: boolean): string {
  if (tab === "revoked") return "Accounts the reviewer revokes are listed here until their removal is recorded.";
  if (tab === "changed") return "Accounts marked for a change appear here.";
  if (tab === "kept") return "Accounts the reviewer keeps are listed here.";
  if (!ready) return "Record every access change and removal before sign-off.";
  return canSignOff ? "Sign off the review to fix it as evidence." : "A program manager who is not the reviewer and decided no account signs it off.";
}

/** The whole row in words, shown on hover where the one meta line ends in an ellipsis. */
function accountTitle(account: AccessReviewAccount, byName: boolean): string | undefined {
  const parts = [
    byName ? null : account.displayName,
    account.role,
    account.reason, account.changeReference,
    account.decidedBy ? `Decided by ${personFact(account.decidedBy)}` : null,
    account.removalReference,
  ].filter((part): part is string => Boolean(part));
  return parts.length > 0 ? parts.join(", ") : undefined;
}

/**
 * DESIGN.md pattern 1 (record detail): one access review with the facts an auditor asks for in the
 * strip (reviewer, due, when the list was frozen, its source, progress), the frozen accounts as list
 * rows under To decide, Revoked and Kept tabs, a row click to decide or to record a removal, and Sign off
 * (pattern 11) as the page's one primary action.
 */
export default function AccessReviewRecord({
  access,
  reviewId,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  reviewId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  useOwnPageHeader(true);
  const host = usePageHostContext();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(accessReviewQuery(access, reviewId));
  const heading = useRef<HTMLHeadingElement>(null);
  const [exporting, setExporting] = useState(false);
  const [chosenTab, setTab] = useState<AccountTab | null>(null);
  const [opened, setOpened] = useState<Opened>(null);
  const [signing, setSigning] = useState(false);
  const [signError, setSignError] = useState("");
  const detail = query.data;
  useRecordTitle(!detail && query.error instanceof ApiError && query.error.status === 404 ? "Access review not found" : detail?.review.systemName);

  useLayoutEffect(() => {
    if (detail) heading.current?.focus();
  }, [detail?.review.id]);

  const failure = query.error;
  const refused = failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
  useLayoutEffect(() => {
    if (refused) onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [refused]);

  const crumbs = (title: string) => (
    <Breadcrumbs label="Access review navigation">
      <BreadcrumbItem href={accessReviewsHref()}>Access reviews</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!detail) {
    if (failure instanceof ApiError && failure.status === 404) {
      return (
        <Page type="record" title="Access review" breadcrumbs={crumbs("Access review")}>
          <RecordNotFound title="Access review not found" back={{ href: accessReviewsHref(), label: "Back to access reviews" }} />
        </Page>
      );
    }
    if (failure && !refused) {
      return (
        <Page type="record" title="Access review" breadcrumbs={crumbs("Access review")}>
          <PageFailure kind="load" title="Could not load this access review." onRetry={() => void query.refetch()} />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={crumbs("Access review")} />
          <PageSkeleton kind="record" label="Loading access review" />
        </ContentStack>
      </Page>
    );
  }

  const { review, accounts } = detail;
  const open = review.status === "in_review";
  const ready = review.decidedCount === review.accountCount && review.openRemovalCount === 0 && review.openChangeCount === 0;
  const unlinked = accounts.filter((row) => row.provider && !row.isMember && row.decision === "keep");
  const exportNotice = "Evidence is available after independent sign-off.";
  const counts = {
    to_decide: accounts.filter((account) => inTab(account, "to_decide")).length,
    revoked: accounts.filter((account) => inTab(account, "revoked")).length,
    changed: accounts.filter((account) => inTab(account, "changed")).length,
    kept: accounts.filter((account) => inTab(account, "kept")).length,
  };
  // An open review opens on the accounts still to decide; a signed-off one has none, so it opens on what was revoked.
  const tab: AccountTab = (open || chosenTab !== "to_decide" ? chosenTab : null)
    ?? (open ? "to_decide" : counts.revoked > 0 ? "revoked" : counts.changed > 0 ? "changed" : "kept");
  const shown = accounts.filter((account) => inTab(account, tab));

  const saved = (next: AccessReviewDetail) => {
    rememberAccessReview(queryClient, access, next);
    setOpened(null);
  };
  const stale = () => {
    setOpened(null);
    toast.failed("This review changed. It now shows its latest state.");
    void queryClient.invalidateQueries({ queryKey: accessReviewKeys.detail(access, reviewId), exact: true });
  };

  async function exportEvidence() {
    setExporting(true);
    try {
      const current = await exportAccessReview(access, reviewId, withRequestTimeout());
      if (current.review.status !== "completed" || !current.review.signedOffAt) {
        toast.failed(exportNotice);
        return;
      }
      const evidence = {
        control: "access-review",
        workspace: access.workspaceId,
        review: current.review,
        decisions: current.accounts.map(({ own: _own, ...row }) => row),
      };
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }));
      link.download = `access-review-${reviewId}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch (error) {
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
      else if (error instanceof ControlScopeError) onAccessChange();
      else if (apiErrorCode(error) === "access_review_not_ready") toast.failed(exportNotice);
      else toast.failed("Could not export the review. Try again.");
    } finally {
      setExporting(false);
    }
  }

  function signOff() {
    if (signing) return;
    setSigning(true);
    setSignError("");
    void signOffAccessReview(access, reviewId, unlinked.map((row) => row.id), withRequestTimeout()).then(
      (next) => {
        rememberAccessReview(queryClient, access, next);
        setOpened(null);
        toast.done("Review signed off. It is now fixed as evidence.");
      },
      (error: unknown) => {
        const code = apiErrorCode(error);
        if (code === "access_review_signer_is_reviewer") setSignError("The reviewer cannot sign off their own review.");
        else if (code === "access_review_signer_decided") setSignError("You decided an account in this review, so another program manager signs it off.");
        else if (code === "access_review_not_ready" || code === "access_review_completed") stale();
        else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
        else if (error instanceof ControlScopeError) onAccessChange();
        else setSignError("Could not sign off the review. Try again.");
      },
    ).finally(() => setSigning(false));
  }

  const actionFor = (account: AccessReviewAccount): Opened => {
    if (!open || !detail.canDecide || account.own) return null;
    if (account.changedOn) return null;
    if (account.state === "removal_open" || account.state === "changed") return { kind: "completion", account };
    if (account.state === "removed") return null;
    return { kind: "decide", account };
  };

  const byName = review.source === "workspace_members";
  const rowsHaveMenus = shown.some((account) => actionFor(account)?.kind === "completion");
  const columns: TableColumn<AccessReviewAccount>[] = [{
    key: "account",
    header: "Account",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (account) => {
      const action = actionFor(account);
      const name = byName ? accountLabel(review, account) : account.account;
      return (
        <RowSummary
          title={action ? (
            <Link
              href={accessReviewsHref({ reviewId })}
              onClick={(event) => {
                event.preventDefault();
                setOpened(action);
              }}
            >
              <bdi>{name}</bdi>
            </Link>
          ) : <Text><bdi>{name}</bdi></Text>}
          status={account.state === "changed" ? <StatusMark form={account.changedOn ? "done" : "attention"} label={account.changedOn ? "Changed" : "Change requested"} />
            : <LifecycleText kind="access_review_account" state={account.state} />}
          meta={<InlineFacts items={[
            account.provider && <Mark kind="connector" id={account.provider} inline>{systemLabel(account.provider)}</Mark>,
            ...accountFacts(account, byName),
            open && account.provider && !account.isMember && account.decision === "keep" && "Needs independent confirmation",
            account.email && account.email !== account.account && <bdi>{account.email}</bdi>,
            account.groups?.length ? <bdi>{account.groups.join(", ")}</bdi> : null,
            account.provider && (account.mfa == null ? "MFA unknown" : account.mfa ? "MFA enabled" : "MFA disabled"),
            account.lastActivity && <>Last active <DateText value={account.lastActivity} withTime /></>,
          ]} />}
          metaTitle={accountTitle(account, byName)}
          menu={action?.kind === "completion" ? (
            <MoreMenu
              alignment="end"
              label={`Actions for ${name}`}
              items={[
                { label: account.state === "changed" ? "Record change" : "Record removal", onClick: () => setOpened({ kind: "completion", account }) },
                { label: "Change decision", onClick: () => setOpened({ kind: "decide", account }) },
              ]}
            />
          ) : undefined}
          keepsMenuSlot={rowsHaveMenus}
        />
      );
    },
  }];

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(review.systemName)}
      title={review.systemName}
      status={<LifecycleText kind="access_review" state={reviewState(review)} />}
      headingRef={heading}
      secondaryActions={open ? (
        <Button label="Export evidence" variant="secondary" isDisabled tooltip={exportNotice} />
      ) : undefined}
      primaryAction={!open ? (
        <Button label="Export evidence" variant="primary" isDisabled={exporting} onClick={() => void exportEvidence()} />
      ) : detail.canSignOff ? (
        <Button
          label="Sign off"
          variant="primary"
          isDisabled={!ready}
          tooltip={ready ? undefined : "Decide every account and record completed changes and removals first."}
          onClick={() => { setSignError(""); setOpened({ kind: "sign_off" }); }}
        />
      ) : undefined}
      notice={query.isRefetchError ? (
        <PageFailure kind="refresh" title="Could not refresh this access review." onRetry={() => void query.refetch()} />
      ) : undefined}
      facts={(
        <Facts placement="page">
          <MetadataListItem label="Reviewer"><Person person={review.reviewer} inline /></MetadataListItem>
          <MetadataListItem label="Due"><DateText value={review.dueOn} /></MetadataListItem>
          <MetadataListItem label="Accounts as of"><DateText value={review.asOf} withTime /></MetadataListItem>
          <MetadataListItem label="Source">
            {review.source === "connected"
              ? review.sourceNote?.split(", ").map(systemLabel).join(", ")
              : review.sourceNote ? <bdi>{review.sourceNote}</bdi> : "Workspace members"}
          </MetadataListItem>
          {[...new Map(accounts.map((row) => [row.provider, row.fetchedAt])).entries()].map(([provider, fetched]) =>
            provider && fetched && <MetadataListItem key={provider} label={`${systemLabel(provider)} fetched`}>
              <DateText value={fetched} withTime />
            </MetadataListItem>)}
          {review.openChangeCount > 0 && <MetadataListItem label="Changes pending">{review.openChangeCount}</MetadataListItem>}
          {open && <MetadataListItem label="Decided">{`${review.decidedCount} of ${review.accountCount}`}</MetadataListItem>}
          {review.signedOffBy && review.signedOffAt && (
            <MetadataListItem label="Signed off">
              <Person person={review.signedOffBy} secondary={<DateText value={review.signedOffAt} />} inline />
            </MetadataListItem>
          )}
        </Facts>
      )}
      overlays={(
        <>
          <OverlayPresence value={opened?.kind === "decide" ? opened : null}>
            {(active) => (
              <DecideAccountDialog
                access={access}
                reviewId={reviewId}
                account={active.account}
                label={accountLabel(review, active.account)}
                onClose={() => setOpened(null)}
                onSaved={saved}
                onAuthFailure={onAccessChange}
                onStale={stale}
              />
            )}
          </OverlayPresence>
          <OverlayPresence value={opened?.kind === "completion" ? opened : null}>
            {(active) => (
              <RecordCompletionDialog
                access={access}
                reviewId={reviewId}
                account={active.account}
                label={accountLabel(review, active.account)}
                onClose={() => setOpened(null)}
                onSaved={saved}
                onAuthFailure={onAccessChange}
                onStale={stale}
              />
            )}
          </OverlayPresence>
          <ConfirmDialog
            isOpen={opened?.kind === "sign_off"}
            title="Sign off this review?"
            description={unlinked.length
              ? `Confirm continued access for these accounts without a workspace identity match — ${unlinked.map((row) => `${systemLabel(row.provider ?? "")} (${row.account})`).join(", ")}. Sign-off locks the review as evidence.`
              : "Sign-off locks the accounts, decisions and completion records as evidence."}
            actionLabel={unlinked.length ? "Confirm access and sign off" : "Sign off"}
            isBusy={signing}
            error={signError}
            onClose={() => { if (!signing) setOpened(null); }}
            onConfirm={signOff}
          />
        </>
      )}
    >
      <ContentStack>
        <ViewTabs
          label="Accounts"
          tabs={[
            ...(open ? [{ id: "to_decide", label: tabLabel("To decide", counts.to_decide), href: accessReviewsHref({ reviewId }) }] : []),
            { id: "changed", label: tabLabel("Changes", counts.changed), href: accessReviewsHref({ reviewId }) },
            { id: "revoked", label: tabLabel("Revoked", counts.revoked), href: accessReviewsHref({ reviewId }) },
            { id: "kept", label: tabLabel("Kept", counts.kept), href: accessReviewsHref({ reviewId }) },
          ]}
          currentId={tab}
          onSelect={(id) => setTab(id === "changed" ? "changed" : id === "revoked" ? "revoked" : id === "kept" ? "kept" : "to_decide")}
          end={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {review.accountCount === 1 ? "1 account" : `${review.accountCount} accounts`}
            </Text>
          )}
        />
        {shown.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title={tab === "to_decide" ? "Every account is decided" : tab === "revoked" ? "No access revoked" : tab === "changed" ? "No changes requested" : "No access kept yet"}
            description={emptyTabDescription(tab, ready, detail.canSignOff)}
          />
        ) : (
          <RegisterTable
            kind="records"
            aria-label="Accounts"
            data={shown}
            idKey="id"
            columns={columns}
            isOneColumnList
          />
        )}
      </ContentStack>
    </Page>
  );
}
