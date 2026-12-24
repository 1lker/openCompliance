import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useMemo, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { providerDisplay } from "../connectors/providerDisplay";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  Actions,
  ContentStack,
  CountLinks,
  EmptyState,
  FilterBar,
  InlineFacts,
  PageFailure,
  RecordPages,
  RegisterTable,
  RowSummary,
  RowWithAction,
  useRowColumns,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  useBulkSelection,
} from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { PersonTitle } from "../ui/layout/RowFacts";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Region } from "../ui/Region";
import { Notice } from "../ui/states/Notice";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import ChooseSourceDrawer from "./ChooseSourceDrawer";
import DecideAccountsDialog from "./DecideAccountsDialog";
import { ListByHand } from "./ListByHand";
import { peopleKeys, peopleSourceQuery, sourceAccountsQuery } from "./queries";
import { peopleHref, type PeopleRoute } from "./route";
import {
  readPeopleSourceNow,
  type PeopleSource,
  type SourceAccount,
  type SourceState,
  type SourceView,
} from "./sourceTransport";

const FIRST_PAGE = { page: 1, peek: null } as const;

/** The most accounts one answer takes, which is one page of the list. */
const SELECTION_MAX = 50;

const viewLabels: Record<SourceView, string> = {
  get to_confirm() { return translate("source.toConfirm"); },
  get left_out() { return translate("source.leftOut"); },
  get people() { return translate("source.inTheList"); },
  get left() { return translate("source.left"); },
};

const emptyTexts: Record<SourceView, string> = {
  get to_confirm() { return translate("source.nothingToConfirm"); },
  get left_out() { return translate("source.nothingLeftOut"); },
  get people() { return translate("source.nobodyInTheList"); },
  get left() { return translate("source.nobodyLeft"); },
};

const leftOutReasons: Record<NonNullable<SourceAccount["leftOutReason"]>, string> = {
  get guest() { return translate("source.guest"); },
  get shared_address() { return translate("source.sharedAddress"); },
  get by_hand() { return translate("source.leftOutByHand"); },
};

function count(source: SourceState, view: SourceView): number {
  return { to_confirm: source.toConfirm, left_out: source.leftOut, people: source.people, left: source.left }[view];
}

export function accountName(account: SourceAccount): string {
  return account.displayName ?? account.email ?? account.id;
}

/** Why the source's latest read gave no people list. */
export function failureText(source: SourceState): string {
  const provider = providerDisplay[source.provider].label;
  switch (source.failure) {
    case "not_connected": return translate("source.failureNotConnected", { provider });
    case "refused": return translate("source.failureRefused", { provider });
    case "rate_limited": return translate("source.failureRateLimited", { provider });
    default: return translate("source.failureUnavailable", { provider });
  }
}

/** What puts the account in the list shown: the state it is in, why it is left out, or the day the person left. */
function StandingFact({ account, view }: { account: SourceAccount; view: SourceView }): ReactNode {
  const { t } = useTranslation("people");
  if (view === "left_out") return account.leftOutReason ? leftOutReasons[account.leftOutReason] : null;
  if (view === "left") {
    return account.leftOn ? <>{t("source.leftOn")} <DateText value={account.leftOn} /></> : t("source.dayNotKnown");
  }
  const state = account.state === "suspended" ? t("source.suspended")
    : account.state === "deleted" ? t("source.deleted")
      : account.state === "not_started" ? t("source.notStarted") : null;
  // Recorded as having left, and the account can still be used.
  if (view === "to_confirm" && account.leftOn) return <>{t("source.leftOn")} <DateText value={account.leftOn} /></>;
  if (view === "to_confirm" && !state && account.addressLeaver) {
    return <>{t("source.addressOf", { name: account.addressLeaver.name })} <DateText value={account.addressLeaver.leftOn} /></>;
  }
  if (!state) return null;
  return account.stateSince ? <>{state} <DateText value={account.stateSince} /></> : state;
}

/** One account: its facts under the column names on a wide screen, and under the name on a narrow one. */
function AccountRow({ account, view, showDepartment, action, menu }: {
  account: SourceAccount;
  view: SourceView;
  showDepartment: boolean;
  action?: ReactNode;
  menu?: ReactNode;
}) {
  const inColumns = useRowColumns();
  const name = accountName(account);
  const email = account.email === name ? null : account.email;
  const standing = <StandingFact account={account} view={view} />;
  const row = (
    <RowSummary
      wrapFacts
      title={<PersonTitle name={name} />}
      columns={[
        // The widest fixed place, so work emails stand whole and start on one line down the list.
        { key: "email", size: "long-time", content: email },
        ...(showDepartment ? [{ key: "department", size: "text" as const, content: account.department }] : []),
        { key: "standing", size: "date", content: standing },
      ]}
      meta={<InlineFacts items={[email, account.department, standing]} />}
      metaTitle={[email, account.department].filter(Boolean).join(" · ")}
      statusSize="none"
      action={inColumns ? action : undefined}
      menu={menu}
    />
  );
  // Stacked, the answer follows the facts instead of standing between them and the name.
  return !inColumns && action ? <RowWithAction summary={row} action={action} /> : row;
}

/**
 * The Source tab (DESIGN.md pattern 1, register, as one-column list rows): the one system the people list comes from
 * and when it was last read, then that directory's accounts by where each stands. Suspended and deleted accounts wait
 * here for someone to say whether the person left; accounts that are no person are left out, with why, and can be put
 * back.
 */
export default function SourceTab({
  access,
  route,
  onNavigate,
  onScopeError,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [choosing, setChoosing] = useState(false);
  const query = useQuery(peopleSourceQuery(access));
  const data = query.data;
  const source = data?.source;

  const changed = (next: PeopleSource) => {
    queryClient.setQueryData(peopleKeys.source(access), next);
    // The people list, its counts and the leavers all follow the source.
    void queryClient.invalidateQueries({
      queryKey: peopleKeys.all(access),
      predicate: ({ queryKey }) => queryKey.at(-1) !== "source",
    });
  };
  const reading = useMutation({
    mutationFn: () => readPeopleSourceNow(access, withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS)),
    onSuccess: (next) => {
      changed(next);
      if (next.source?.current) toast.done(t("source.readDone"));
    },
    onError: (failure) => {
      if (failure instanceof ControlScopeError || isAuthError(failure)) onScopeError(failure);
      else toast.failed(apiErrorCode(failure) === "collection_paused" ? t("source.paused") : t("source.couldNotRead"));
    },
  });

  if (query.isPending) return <RegionSkeleton label={t("source.loading")} rows={6} />;
  if (!data) {
    return <PageFailure kind="load" title={t("source.couldNotLoad")} isRetrying={query.isRefetching}
      onRetry={() => void query.refetch()} />;
  }

  const hrNames = data.hrSystems.map((system) => providerDisplay[system].label).join(", ");
  return (
    <>
      {source ? (
        <Region
          title={providerDisplay[source.provider].label}
          mark={{ kind: "connector", id: source.provider }}
          actions={(
            <>
              <Button label={t("source.readNow")} variant="secondary" isLoading={reading.isPending} onClick={() => reading.mutate()} />
              <Button label={t("source.change")} variant="secondary" onClick={() => setChoosing(true)} />
            </>
          )}
        >
          <ContentStack>
            <InlineFacts items={[
              source.readAt
                ? <Fragment key="read">{t("source.lastRead")} <DateText value={source.readAt} withTime /></Fragment>
                : t("source.notReadYet"),
              <Fragment key="next">{t("source.nextRead")} <DateText value={source.nextReadAt} withTime /></Fragment>,
            ]} />
            {source.failure && (
              <Notice
                status="warning"
                title={failureText(source)}
                description={t("source.failureConsequence")}
                action={source.failure === "not_connected" || source.failure === "refused"
                  ? <ActionLink href={providerDisplay[source.provider].setup?.href ?? workspaceHref("connectors")} label={t("source.openConnection")} />
                  : undefined}
              />
            )}
          </ContentStack>
        </Region>
      ) : data.hrSystems.length > 0 ? (
        <Region
          title={t("source.hrSystems")}
          actions={<Button label={t("source.change")} variant="secondary" onClick={() => setChoosing(true)} />}
        >
          <Text>{t("source.fromHr", { systems: hrNames })}</Text>
        </Region>
      ) : (
        <EmptyState variant="first-use" hint={t("source.noneHint")}
          action={<Button label={t("source.choose")} variant="secondary" onClick={() => setChoosing(true)} />}>
          {t("source.none")}
        </EmptyState>
      )}
      {!source && data.hrSystems.length === 0 && data.byHand.people > 0 && (
        <ListByHand access={access} list={data.byHand} onChanged={changed} onScopeError={onScopeError} />
      )}
      {source?.readAt && (
        <SourceAccounts key={source.provider} access={access} source={source} route={route} onNavigate={onNavigate}
          onChanged={changed} onScopeError={onScopeError} />
      )}
      <OverlayPresence value={choosing ? true : null}>
        <ChooseSourceDrawer access={access} data={data} onClose={() => setChoosing(false)} onScopeError={onScopeError}
          onChosen={(next) => {
            changed(next);
            setChoosing(false);
            onNavigate({ accounts: null, q: "", ...FIRST_PAGE });
            toast.done(t("source.changed"));
          }} />
      </OverlayPresence>
    </>
  );
}

function SourceAccounts({
  access,
  source,
  route,
  onNavigate,
  onChanged,
  onScopeError,
}: {
  access: WorkspaceAccess;
  source: SourceState;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onChanged: (next: PeopleSource) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const narrow = useIsNarrow();
  const [deciding, setDeciding] = useState<SourceAccount[] | null>(null);
  const view = route.accounts ?? (source.toConfirm > 0 ? "to_confirm" : "people");
  const query = useQuery(sourceAccountsQuery(access, { view, q: route.q, page: route.page }));
  const page = query.data;
  const accounts = useMemo(() => page?.accounts ?? [], [page]);
  const searchBox = useDebouncedSearch(route.q, (committed) => onNavigate({ q: committed, ...FIRST_PAGE }), {
    discardOn: `${view}-${route.page}`,
  });
  // Only what waits for an answer is answered for several accounts at once.
  const canSelect = view === "to_confirm" && source.current && !narrow;
  const selection = useBulkSelection<SourceAccount>({
    rows: accounts,
    idKey: "id",
    getLabel: accountName,
    limit: SELECTION_MAX,
    scopeKey: JSON.stringify([access.workspaceId, access.memberId, access.role, view, route.q, route.page]),
  });
  const plugins = useMemo(() => (canSelect ? { selection: selection.plugin } : undefined), [canSelect, selection.plugin]);
  const showDepartment = accounts.some((account) => account.department);
  const countText = page
    ? page.total > accounts.length
      ? t("source.shown", { total: inlineCount(page.total), shown: inlineCount(accounts.length) })
      : t("source.total", { count: page.total, value: inlineCount(page.total) })
    : undefined;

  const showView = (next: SourceView) => ({
    href: peopleHref({ tab: "source", accounts: next }),
    isCurrent: view === next,
    onClick: (event: React.MouseEvent) => {
      if (!isPlainLinkClick(event)) return;
      event.preventDefault();
      onNavigate({ accounts: next, q: "", ...FIRST_PAGE });
    },
  });

  const factHeaders = [
    { key: "email", label: t("source.email") },
    ...(showDepartment ? [{ key: "department", label: t("source.department") }] : []),
    { key: "standing", label: t("peopleList.status") },
  ];
  const columns: TableColumn<SourceAccount>[] = [{
    key: "account",
    header: t("source.account"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (account) => {
      const name = accountName(account);
      const isOpenQuestion = view === "to_confirm";
      return (
        <AccountRow
          account={account}
          view={view}
          showDepartment={showDepartment}
          action={isOpenQuestion && source.current
            ? <Button label={t("source.answer")} aria-label={t("source.answerFor", { name })} variant="secondary" onClick={() => setDeciding([account])} />
            : undefined}
          menu={!isOpenQuestion && source.current
            ? <MoreMenu alignment="end" label={t("source.actionsFor", { name })}
              items={[{ label: t("source.correct"), onClick: () => setDeciding([account]) }]} />
            : undefined}
        />
      );
    },
  }];

  const filterBar = (
    <FilterBar
      label={t("source.filterAccounts")}
      committedSearch={route.q}
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
    >
      <TextInput
        label={t("source.searchAccounts")}
        isLabelHidden
        placeholder={t("source.searchAccounts")}
        type="search"
        enterKeyHint="search"
        startIcon="search"
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
    </FilterBar>
  );

  return (
    <Region title={t("source.accounts")}>
      <ContentStack>
        <CountLinks
          asFilters
          aria-label={t("source.accountViews")}
          items={(["to_confirm", "left_out", "people", "left"] as const).map((id) => ({
            id, label: <Text color="secondary">{viewLabels[id]}</Text>, count: count(source, id), ...showView(id),
          }))}
        />
        {canSelect ? (
          <SelectionToolbarSlot
            filterBar={filterBar}
            selectionToolbar={selection.state.hasSelection ? (
              <SelectionToolbarFrame
                aria-label={t("source.selectedActions")}
                selection={selection.state}
                label={t("source.selected")}
                clearLabel={t("source.unselectAll")}
                renderSelectionLabel={(selected) => selection.countLabel(selected)}
                startContent={(
                  <Actions>
                    <Button label={t("source.answer")} variant="secondary"
                      onClick={() => setDeciding(accounts.filter((account) => selection.state.selectedKeys.has(account.id)))} />
                  </Actions>
                )}
              />
            ) : undefined}
          />
        ) : filterBar}
        {query.isError && page && (
          <PageFailure kind="refresh" title={t("source.couldNotRefreshAccounts")} loadedAt={query.dataUpdatedAt || undefined}
            isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
        )}
        {query.isPending ? (
          <RegionSkeleton label={t("source.loadingAccounts")} rows={6} />
        ) : !page ? (
          <PageFailure kind="load" title={t("source.couldNotLoadAccounts")} isRetrying={query.isRefetching}
            onRetry={() => void query.refetch()} />
        ) : accounts.length === 0 ? (
          route.q.trim() ? (
            <EmptyState variant="no-results"
              action={<Button label={t("source.clearSearch")} variant="secondary" onClick={() => onNavigate({ q: "", ...FIRST_PAGE })} />}>
              {t("source.noMatch")}
            </EmptyState>
          ) : <EmptyState variant="first-use">{emptyTexts[view]}</EmptyState>
        ) : (
          <RegisterTable
            kind="records"
            aria-label={viewLabels[view]}
            data={accounts}
            idKey="id"
            columns={columns}
            plugins={plugins}
            isOneColumnList
            factHeaders={factHeaders}
            pagination={(
              <RecordPages label={t("source.accountPages")} page={route.page} hasMore={page.page * page.pageSize < page.total}
                isDisabled={query.isFetching} pageSize={page.pageSize} itemCount={accounts.length}
                onChange={(next) => onNavigate({ page: next, peek: null }, { settled: true })} />
            )}
          />
        )}
      </ContentStack>
      <OverlayPresence value={deciding}>
        {(chosen) => (
          <DecideAccountsDialog access={access} provider={source.provider} accounts={chosen} view={view}
            onClose={() => setDeciding(null)} onScopeError={onScopeError}
            onDecided={(next) => {
              selection.clear();
              setDeciding(null);
              onChanged(next);
            }} />
        )}
      </OverlayPresence>
    </Region>
  );
}
