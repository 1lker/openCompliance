import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { translate } from "../i18n/accessReviews";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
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
import { ActionLink } from "../ui/layout/ActionLink";
import { FactAction } from "../ui/layout/FactAction";
import { TextLink } from "../ui/layout/TextLink";
import { controlRecordHref } from "../controls/links";
import { MANAGE_ACCESS_REVIEWS_REQUIRES, meets } from "../workspace-session/capabilities";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, InlineFacts, InlineRow, Page, PageFailure, RegisterTable, RowSummary, TightStack, ViewTabs } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, personFact } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { ReviewStatus } from "./AccessReviewList";
import { AddEvidenceDrawer } from "./AddEvidenceDrawer";
import { DecideAccountDialog, RecordCompletionDialog } from "./AccountDialogs";
import { accessReviewKeys, accessReviewQuery, rememberAccessReview } from "./queries";
import { accessReviewsHref, type AccessReviewRoute } from "./route";
import { StatusMark } from "../ui/status/StatusMark";
import { Mark } from "../ui/marks/Mark";
import { systemLabel } from "./systems";
import { serviceResponsible } from "./serviceAccounts";
import { exportAccessReview, signOffAccessReview, type AccessReviewAccount, type AccessReviewDetail } from "./transport";
import { saveBlob } from "../shared/download";

type AccountTab = "to_decide" | "revoked" | "changed" | "kept";
type Opened = { kind: "decide" | "completion"; account: AccessReviewAccount } | { kind: "sign_off" | "evidence" } | null;

function inTab(account: AccessReviewAccount, tab: AccountTab): boolean {
  if (tab === "to_decide") return account.state === "to_decide";
  if (tab === "changed") return account.state === "changed";
  if (tab === "kept") return account.state === "kept";
  return account.state === "removal_open" || account.state === "removed";
}

/**
 * How the review names an account: a workspace member by their name (never their member ID), an account from
 * a pasted list by its login, with the name the list gave it.
 */
function accountLabel(review: AccessReviewDetail["review"], account: AccessReviewAccount): string {
  if (review.source === "workspace_members") return account.displayName ?? translate("unnamed");
  return account.displayName ? translate("namedAccount", { name: account.displayName, account: account.account }) : account.account;
}

// Workspace snapshots store preset labels followed by an optional, free-form custom role.
function memberRole(role: string): string {
  const marker = ", custom: ";
  const index = role.indexOf(marker);
  const presets = index < 0 ? role : role.slice(0, index);
  const roles = presets.split(", ").map((name) => translate(`roles.${name}`, { defaultValue: name })).join(", ");
  return index < 0 ? roles : translate("customRole", { roles, name: role.slice(index + marker.length) });
}

function AccountStatus({ account }: { account: AccessReviewAccount }) {
  const { t } = useTranslation("access-reviews");
  switch (account.state) {
    case "to_decide": return <StatusMark form="attention" label={t("toDecide")} />;
    case "kept": return <StatusMark form="plain" label={t("kept")} />;
    case "removal_open": return <StatusMark form="attention" label={t("removalOpen")} />;
    case "removed": return <StatusMark form="done" label={t("removed")} />;
    case "changed": return account.changedOn
      ? <StatusMark form="done" label={t("changed")} />
      : <StatusMark form="attention" label={t("changeRequested")} />;
  }
}

/** At most three short facts per row: who the account is, then what happened to it. */
function accountFacts(account: AccessReviewAccount, byName: boolean) {
  const service = account.serviceAccount;
  const who = service ? translate("serviceAccount")
    : !byName && account.displayName ? <bdi>{account.displayName}</bdi> : account.role && <bdi>{account.role}</bdi>;
  const decided = account.decidedBy && account.decidedAt
    && <>{personFact(account.decidedBy)}, <DateText value={account.decidedAt} /></>;
  if (account.state === "to_decide" && service) {
    return [who, translate("serviceResponsible", { person: serviceResponsible(service) }), account.own && translate("ownService")];
  }
  if (account.state === "to_decide") {
    return [who, !byName && account.displayName && account.role && <bdi>{account.role}</bdi>, account.own && translate("own")];
  }
  if (account.changedOn) return [who, <>{translate("changed")} <DateText value={account.changedOn} /></>,
    account.changeReference && <bdi>{account.changeReference}</bdi>, account.changeRecordedBy && personFact(account.changeRecordedBy)];
  if (account.state === "kept" || account.state === "changed") return [who, account.reason && <bdi>{account.reason}</bdi>, decided];
  if (account.state === "removal_open") return [who, account.reason && <bdi>{account.reason}</bdi>, decided];
  return [
    who,
    account.removedOn && <>{translate("removed")} <DateText value={account.removedOn} /></>,
    account.removalReference && <bdi>{account.removalReference}</bdi>,
  ];
}

function emptyTabDescription(tab: AccountTab, ready: boolean, detail: AccessReviewDetail): string {
  if (tab === "revoked") return translate("revokedHint");
  if (tab === "changed") return translate("changesHint");
  if (tab === "kept") return translate("keptHint");
  if (!ready) return translate("pendingHint");
  if (detail.lacksSigner) return translate("noSigner");
  return detail.canSignOff ? translate("signHint") : translate("signerHint");
}

/** The whole row in words, shown on hover where the one meta line ends in an ellipsis. */
function accountTitle(account: AccessReviewAccount, byName: boolean): string | undefined {
  const parts = [
    byName ? null : account.displayName,
    account.role,
    account.serviceAccount ? translate("serviceResponsible", { person: serviceResponsible(account.serviceAccount) }) : null,
    account.reason, account.changeReference,
    account.decidedBy ? translate("decidedBy", { name: personFact(account.decidedBy) }) : null,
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
  const [chosenTab, setTab] = useState<AccountTab | null>(null);
  const [opened, setOpened] = useState<Opened>(null);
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
      <PageSkeleton kind="record" label={t("loading")} breadcrumbs={crumbs(t("review"))} />
    );
  }

  const { review, accounts, evidence } = detail;
  const open = review.status === "in_review";
  const ready = review.decidedCount === review.accountCount && review.openRemovalCount === 0 && review.openChangeCount === 0;
  const canAddEvidence = !open && meets(access, MANAGE_ACCESS_REVIEWS_REQUIRES);
  const unlinked = accounts.filter((row) => row.provider && !row.isMember && row.decision === "keep");
  const exportNotice = t("exportNotice");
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
    toast.failed(t("stale"));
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
    if (signing) return;
    setSigning(true);
    setSignError("");
    void signOffAccessReview(access, reviewId, unlinked.map((row) => row.id), withRequestTimeout()).then(
      (next) => {
        rememberAccessReview(queryClient, access, next);
        // The signed result is offered as evidence at once; closing the drawer leaves the action in the facts.
        setOpened({ kind: "evidence" });
        toast.done(t("signedToast"));
      },
      (error: unknown) => {
        const code = apiErrorCode(error);
        if (code === "access_review_signer_is_reviewer") setSignError(t("reviewerCannotSign"));
        else if (code === "access_review_signer_decided") setSignError(t("deciderCannotSign"));
        else if (code === "access_review_not_ready" || code === "access_review_completed") stale();
        else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
        else if (error instanceof ControlScopeError) onAccessChange();
        else setSignError(t("signFailed"));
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
    header: t("account"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (account) => {
      const action = actionFor(account);
      const displayAccount = byName && account.role ? { ...account, role: memberRole(account.role) } : account;
      const name = byName ? accountLabel(review, account) : account.account;
      const title = action ? (
        <Link
          href={accessReviewsHref(route)}
          onClick={(event) => {
            event.preventDefault();
            setOpened(action);
          }}
        >
          <bdi>{name}</bdi>
        </Link>
      ) : <Text><bdi>{name}</bdi></Text>;
      return (
        <RowSummary
          title={account.provider ? <Mark kind="connector" id={account.provider}>{title}</Mark> : title}
          status={<AccountStatus account={account} />}
          meta={<InlineFacts items={[
            account.provider && systemLabel(account.provider),
            ...accountFacts(displayAccount, byName),
            open && account.provider && !account.isMember && account.decision === "keep" && t("needsConfirmation"),
            account.email && account.email !== account.account && <bdi>{account.email}</bdi>,
            account.groups?.length ? <bdi>{account.groups.join(", ")}</bdi> : null,
            account.provider && (account.mfa == null ? t("unknownMfa") : account.mfa ? t("enabledMfa") : t("disabledMfa")),
            account.lastActivity && <>{t("lastActive")} <DateText value={account.lastActivity} withTime /></>,
          ]} />}
          metaTitle={accountTitle(displayAccount, byName)}
          menu={action?.kind === "completion" ? (
            <MoreMenu
              alignment="end"
              label={t("actions", { name })}
              items={[
                { label: account.state === "changed" ? t("recordChange") : t("recordRemoval"), onClick: () => setOpened({ kind: "completion", account }) },
                { label: t("changeDecision"), onClick: () => setOpened({ kind: "decide", account }) },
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
      status={<ReviewStatus review={review} />}
      headingRef={heading}
      secondaryActions={open ? (
        <Button label={t("export")} variant="secondary" isDisabled tooltip={exportNotice} />
      ) : undefined}
      primaryAction={!open && detail.allAccounts ? (
        <Button label={t("export")} variant="primary" isDisabled={exporting} onClick={() => void exportEvidence()} />
      ) : open && detail.canSignOff ? (
        <Button
          label={t("sign")}
          variant="primary"
          isDisabled={!ready}
          tooltip={ready ? undefined : t("signBlocked")}
          onClick={() => { setSignError(""); setOpened({ kind: "sign_off" }); }}
        />
      ) : undefined}
      notice={query.isRefetchError ? (
        <PageFailure kind="refresh" title={t("refreshFailed")} onRetry={() => void query.refetch()} />
      ) : undefined}
      facts={(
        <Facts placement="page">
          <MetadataListItem label={t("reviewer")}><Person person={review.reviewer} inline /></MetadataListItem>
          {review.systemReviewers.map(({ provider, reviewer }) => (
            <MetadataListItem key={provider} label={t("systemReviewer", { system: systemLabel(provider) })}>
              <Person person={reviewer} inline />
            </MetadataListItem>
          ))}
          <MetadataListItem label={t("due")}>{review.overdue ? <LateFact><DateText value={review.dueOn} /></LateFact> : <DateText value={review.dueOn} />}</MetadataListItem>
          {review.repeat && (
            <MetadataListItem label={t("repeat")}>
              {t(`repeats.${review.repeat.interval}`)}
            </MetadataListItem>
          )}
          {review.repeat && (
            <MetadataListItem label={t("nextReview")}>
              <DateText value={review.repeat.nextOn} />
            </MetadataListItem>
          )}
          <MetadataListItem label={t("snapshot")}><DateText value={review.asOf} withTime /></MetadataListItem>
          <MetadataListItem label={t("source")}>
            {review.source === "connected"
              ? review.sourceNote?.split(", ").map(systemLabel).join(", ")
              : review.sourceNote ? <bdi>{review.sourceNote}</bdi> : t("workspaceMembers")}
          </MetadataListItem>
          {[...new Map(accounts.map((row) => [row.provider, row.fetchedAt])).entries()].map(([provider, fetched]) =>
            provider && fetched && <MetadataListItem key={provider} label={t("providerFetched", { system: systemLabel(provider) })}>
              <DateText value={fetched} withTime />
            </MetadataListItem>)}
          {review.openChangeCount > 0 && <MetadataListItem label={t("pendingChanges")}>{formatCount(review.openChangeCount)}</MetadataListItem>}
          {open && <MetadataListItem label={t("decided")}>{t("decidedCount", { decided: formatCount(review.decidedCount), total: formatCount(review.accountCount) })}</MetadataListItem>}
          {review.signedOffBy && review.signedOffAt && (
            <MetadataListItem label={t("signed")}>
              <Person person={review.signedOffBy} secondary={<DateText value={review.signedOffAt} />} inline />
            </MetadataListItem>
          )}
          {canAddEvidence && (
            <MetadataListItem label={t("evidenceFor")}>
              {evidence?.controls.length ? (
                <InlineRow justify="between" wrap="nowrap">
                  <TightStack>
                    {evidence.controls.map((control) => (
                      <TextLink key={control.id} href={controlRecordHref(control.id)}><bdi>{control.title}</bdi></TextLink>
                    ))}
                  </TightStack>
                  <IconButton variant="ghost" icon={<Icon icon="oc:add" />} tooltip={t("evidenceAddControl")}
                    label={t("evidenceAddControl")} onClick={() => setOpened({ kind: "evidence" })} />
                </InlineRow>
              ) : (
                <FactAction variant="ghost" icon={<Icon icon="oc:add" />} label={t("evidenceAddControl")}
                  onClick={() => setOpened({ kind: "evidence" })} />
              )}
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
            description={unlinked.length
              ? t("unlinked", { accounts: unlinked.map((row) => t("namedAccount", { name: systemLabel(row.provider ?? ""), account: row.account })).join(", ") })
              : t("locks")}
            actionLabel={unlinked.length ? t("confirmAccess") : t("sign")}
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
          label={t("accounts")}
          tabs={[
            ...(open ? [{ id: "to_decide", label: t("toDecide"), endContent: <TabCount value={counts.to_decide} />, href: accessReviewsHref(route) }] : []),
            { id: "changed", label: t("changes"), endContent: <TabCount value={counts.changed} />, href: accessReviewsHref(route) },
            { id: "revoked", label: t("revoked"), endContent: <TabCount value={counts.revoked} />, href: accessReviewsHref(route) },
            { id: "kept", label: t("kept"), endContent: <TabCount value={counts.kept} />, href: accessReviewsHref(route) },
          ]}
          currentId={tab}
          onSelect={(id) => setTab(id === "changed" ? "changed" : id === "revoked" ? "revoked" : id === "kept" ? "kept" : "to_decide")}
          end={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {t("accountCount", { count: review.accountCount, formattedCount: formatCount(review.accountCount) })}
            </Text>
          )}
        />
        {shown.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title={tab === "to_decide" ? t("allDecided") : tab === "revoked" ? t("noRevoked") : tab === "changed" ? t("noChanges") : t("noKept")}
            description={emptyTabDescription(tab, ready, detail)}
            actions={tab === "to_decide" && ready && detail.lacksSigner && meets(access, "workspace_administration:workspace")
              ? <ActionLink href={workspaceHref("members")} label={t("addSigner")} />
              : undefined}
          />
        ) : (
          <RegisterTable
            kind="records"
            aria-label={t("accounts")}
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
