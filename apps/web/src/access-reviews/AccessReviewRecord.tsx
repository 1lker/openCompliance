import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { translate } from "../i18n/accessReviews";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { TitleFacts } from "../ui/layout/TitleFacts";
import { ActionLink } from "../ui/layout/ActionLink";
import { lacksViewCapability, MANAGE_ACCESS_REVIEWS_REQUIRES, meets } from "../workspace-session/capabilities";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Page, PageFailure, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { ReviewStatus } from "./AccessReviewList";
import { AddEvidenceDrawer } from "./AddEvidenceDrawer";
import { DecideAccountDialog, DecideSeveralDialog, RecordCompletionDialog } from "./AccountDialogs";
import { accountLabel } from "./accountText";
import { DecideAccounts, type AccountAction } from "./DecideAccounts";
import { FinishedReview, FinishedReviewFacts } from "./FinishedReview";
import { accessReviewKeys, accessReviewQuery, rememberAccessReview } from "./queries";
import { formerManagersText, nextSignersText, otherDecisionText } from "./reviewSentence";
import { accessReviewsHref, type AccessReviewRoute } from "./route";
import { systemLabel } from "./systems";
import { unlistedAccounts } from "./unlistedAccounts";
import { exportAccessReview, signOffAccessReview, type AccessReviewDetail } from "./transport";
import { saveBlob } from "../shared/download";

type Opened = AccountAction | { kind: "sign_off"; read: AccessReviewDetail } | { kind: "evidence" } | null;

/** What still has to happen once every account is decided. */
function allDecidedText(ready: boolean, detail: AccessReviewDetail): string {
  if (!ready) return translate("pendingHint");
  if (detail.lacksSigner) return detail.needsOtherDecision ? otherDecisionText(detail) : translate("noSigner");
  if (detail.participantSigns) {
    return [!detail.canSignOff && nextSignersText(detail), translate(detail.signsAsParticipant ? "signTookPart" : "participantSigns"), formerManagersText(detail)]
      .filter(Boolean).join(" ");
  }
  return detail.canSignOff ? translate("signHint") : nextSignersText(detail) ?? translate("signerHint");
}

/**
 * DESIGN.md pattern 1 (record detail): one access review. An open one is a list to work through (`DecideAccounts`)
 * under who reviews it, its due date and the day its accounts are from, with Sign off (pattern 11) as the page's one
 * primary action; a finished one says what it came to (`FinishedReview`).
 */
export default function AccessReviewRecord({
  access,
  reviewId,
  route,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  reviewId: string;
  route: AccessReviewRoute;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("access-reviews");
  useOwnPageHeader(true);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(accessReviewQuery(access, reviewId));
  const heading = useRef<HTMLHeadingElement>(null);
  const [exporting, setExporting] = useState(false);
  const [opened, setOpened] = useState<Opened>(null);
  /** The accounts of the last decision saved on this page, until the list has moved the focus on from them. */
  const decidedHere = useRef<readonly string[]>([]);
  const [signing, setSigning] = useState(false);
  const [signError, setSignError] = useState("");
  const detail = query.data;
  useRecordTitle(!detail && query.error instanceof ApiError && query.error.status === 404 ? t("notFound") : detail?.review.systemName);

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
    <Breadcrumbs label={t("navigation")}>
      <BreadcrumbItem href={accessReviewsHref({ ...route, reviewId: null })}>{t("reviews")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!detail) {
    if (failure instanceof ApiError && failure.status === 404) {
      return (
        <Page type="record" title={t("review")} breadcrumbs={crumbs(t("review"))}>
          <RecordNotFound title={t("notFound")} back={{ href: accessReviewsHref({ ...route, reviewId: null }), label: t("back") }} />
        </Page>
      );
    }
    if (failure && !refused) {
      return (
        <Page type="record" title={t("review")} breadcrumbs={crumbs(t("review"))}>
          <PageFailure kind="load" title={t("loadFailed")} onRetry={() => void query.refetch()} />
        </Page>
      );
    }
    return (
      <PageSkeleton kind="record" hasOutcome={route.status === "completed"} label={t("loading")} breadcrumbs={crumbs(t("review"))} />
    );
  }

  const { review, accounts } = detail;
  const open = review.status === "in_review";
  const unlisted = unlistedAccounts(detail);
  const ready = review.decidedCount === review.accountCount && review.openRemovalCount === 0 && review.openChangeCount === 0;
  // The drawer lists the controls, so it is only for a member who reads them.
  const mayAddEvidence = meets(access, MANAGE_ACCESS_REVIEWS_REQUIRES) && !lacksViewCapability(access, "controls");
  const canAddEvidence = !open && mayAddEvidence;
  // The confirmation names, and signs, the decisions as they stood when it was opened.
  const unlinked = (opened?.kind === "sign_off" ? opened.read.accounts : accounts).filter((row) => row.provider && !row.isMember && row.decision === "keep");
  const exportNotice = t("exportNotice");
  const undecided = review.accountCount - review.decidedCount;
  const toCarryOut = review.openRemovalCount + review.openChangeCount;

  const saved = (next: AccessReviewDetail, accountIds: readonly string[] = []) => {
    decidedHere.current = accountIds;
    rememberAccessReview(queryClient, access, next);
    setOpened(null);
  };
  const stale = (reason = t("stale")) => {
    setOpened(null);
    toast.failed(reason);
    void queryClient.invalidateQueries({ queryKey: accessReviewKeys.detail(access, reviewId), exact: true });
  };

  /** After a refused save: the dialog stays open with what was typed and says what became of its accounts. */
  const readAgain = async () => {
    const { data, isSuccess } = await query.refetch();
    return isSuccess ? data : undefined;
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
        formerManagers: current.formerManagers,
        decisions: current.accounts.map(({ own: _own, decideAgain: _decideAgain, ...row }) => row),
      };
      saveBlob(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }), `access-review-${reviewId}.json`);
    } catch (error) {
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
      else if (error instanceof ControlScopeError) onAccessChange();
      else if (apiErrorCode(error) === "access_review_not_ready") toast.failed(exportNotice);
      else toast.failed(t("exportFailed"));
    } finally {
      setExporting(false);
    }
  }

  function signOff() {
    if (signing || opened?.kind !== "sign_off") return;
    setSigning(true);
    setSignError("");
    void signOffAccessReview(access, reviewId, unlinked.map((row) => row.id), opened.read.latestDecisionAt, withRequestTimeout()).then(
      (next) => {
        rememberAccessReview(queryClient, access, next);
        // The signed result is offered as evidence at once; closing the drawer leaves the action in the facts.
        setOpened(mayAddEvidence ? { kind: "evidence" } : null);
        toast.done(t("signedToast"));
      },
      (error: unknown) => {
        const code = apiErrorCode(error);
        // Somebody who took no part may have joined since the page was read, so what it says is read again.
        if (code === "access_review_signer_is_reviewer") stale(t("reviewerCannotSign"));
        else if (code === "access_review_signer_decided") stale(t("deciderCannotSign"));
        else if (code === "access_review_not_ready" || code === "access_review_completed"
          || code === "revision_changed") stale();
        else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
        else if (error instanceof ControlScopeError) onAccessChange();
        else setSignError(t("signFailed"));
      },
    ).finally(() => setSigning(false));
  }

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(review.systemName)}
      title={review.systemName}
      status={<ReviewStatus review={review} />}
      headingRef={heading}
      secondaryActions={open && detail.canSignOff && !ready ? (
        <Text color="secondary">
          {undecided > 0
            ? t("leftToDecide", { count: undecided, formattedCount: formatCount(undecided) })
            : t("leftToCarryOut", { count: toCarryOut, formattedCount: formatCount(toCarryOut) })}
        </Text>
      ) : undefined}
      primaryAction={!open && detail.allAccounts ? (
        <Button label={t("export")} variant="secondary" isDisabled={exporting} onClick={() => void exportEvidence()} />
      ) : open && detail.canSignOff ? (
        <Button
          label={t("sign")}
          variant="primary"
          isDisabled={!ready}
          tooltip={ready ? undefined : t("signBlocked")}
          onClick={() => { setSignError(""); setOpened({ kind: "sign_off", read: detail }); }}
        />
      ) : undefined}
      notice={query.isRefetchError ? (
        <PageFailure kind="refresh" title={t("refreshFailed")} onRetry={() => void query.refetch()} />
      ) : undefined}
      plainFacts={!open}
      factsOnTab={open}
      facts={!open ? <FinishedReviewFacts detail={detail} onAddEvidence={canAddEvidence ? () => setOpened({ kind: "evidence" }) : undefined} /> : (
        <TightStack>
          <TitleFacts facts={[
            { label: t("reviewer"), value: <Person person={review.reviewer} inline /> },
            { label: t("due"), value: review.overdue ? <LateFact><DateText value={review.dueOn} /></LateFact> : <DateText value={review.dueOn} /> },
            { label: t("snapshot"), value: <DateText value={review.asOf} /> },
          ]} />
          {unlisted && <Text color="secondary">{t("notInListLine", { accounts: unlisted })}</Text>}
        </TightStack>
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
                initialDecision={active.decision}
                onClose={() => setOpened(null)}
                onSaved={(next) => saved(next, [active.account.id])}
                onAuthFailure={onAccessChange}
                onRefused={readAgain}
              />
            )}
          </OverlayPresence>
          <OverlayPresence value={opened?.kind === "several" ? opened : null}>
            {(active) => (
              <DecideSeveralDialog
                access={access}
                review={review}
                accounts={active.accounts}
                decision={active.decision}
                onClose={() => setOpened(null)}
                onSaved={(next) => saved(next, active.accounts.map(({ id }) => id))}
                onAuthFailure={onAccessChange}
                onRefused={readAgain}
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
                onSaved={(next) => saved(next, [active.account.id])}
                onAuthFailure={onAccessChange}
                onRefused={readAgain}
              />
            )}
          </OverlayPresence>
          <AddEvidenceDrawer
            access={access}
            detail={detail}
            isOpen={opened?.kind === "evidence"}
            onClose={() => setOpened(null)}
            onSaved={saved}
            onAuthFailure={onAccessChange}
          />
          <ConfirmDialog
            cancelLabel={t("cancel")}
            isOpen={opened?.kind === "sign_off"}
            title={t("confirmSign")}
            description={[
              detail.signsAsParticipant && t("signTookPart"),
              detail.signsAsParticipant && formerManagersText(detail),
              unlinked.length
                ? t("unlinked", { accounts: unlinked.map((row) => t("namedAccount", { name: systemLabel(row.provider ?? ""), account: row.account })).join(", ") })
                : t("locks"),
            ].filter(Boolean).join(" ")}
            actionLabel={unlinked.length ? t("confirmAccess") : t("sign")}
            actionVariant="primary"
            isBusy={signing}
            error={signError}
            onClose={() => { if (!signing) setOpened(null); }}
            onConfirm={signOff}
          />
        </>
      )}
    >
      {!open ? <FinishedReview detail={detail} /> : (
        <DecideAccounts
          access={access}
          detail={detail}
          tabHref={accessReviewsHref(route)}
          onAction={setOpened}
          decidedHere={decidedHere}
          onSaved={saved}
          onStale={stale}
          onAuthFailure={onAccessChange}
          emptyState={(
            <EmptyState
              isCompact
              headingLevel={2}
              title={t("allDecided")}
              description={allDecidedText(ready, detail)}
              actions={ready && detail.lacksSigner && meets(access, "workspace_administration:workspace")
                ? <ActionLink href={workspaceHref("members")} label={t("addSigner")} />
                : undefined}
            />
          )}
        />
      )}
    </Page>
  );
}
