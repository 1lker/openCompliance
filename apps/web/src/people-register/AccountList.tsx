import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { systemName, unnamedMembers } from "../access-reviews/accountText";
import { inlineCount, translate } from "../i18n/people";
import { workspaceHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  CountLinks,
  EmptyState,
  Facts,
  FilterBar,
  FilterFooter,
  FilterSelector,
  InlineFacts,
  PageFailure,
  RecordPages,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { FactLines, LateFact, PersonTitle } from "../ui/layout/RowFacts";
import { TextLink } from "../ui/layout/TextLink";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { truncateMiddle } from "../ui/truncate";
import type { AccountFilter, SystemAccount, SystemAccountSummary } from "./accountsTransport";
import { AccountHistory } from "./AccountHistory";
import { SourceNotices, systemsText } from "./AccountParts";
import { ACCOUNT_FILTERS } from "./listFilters";
import { MonthSelector } from "./MonthSelector";
import { accountsPageQuery } from "./queries";
import { peopleHref, personRecordHref, type PeopleRoute } from "./route";

const FIRST_PAGE = { page: 1, peek: null } as const;
/** How many roles or groups a row names before it counts the rest; the peek names them all. */
const SHOWN_ROLES = 2;
const EVERY_SYSTEM = "all";

/** AWS reports only when a user last signed in to the console with a password, never the use of an access key. */
const CONSOLE_SIGN_IN_ONLY = "aws";

const FILTER_LABELS: Record<AccountFilter, string> = {
  get open() { return translate("accountList.everyAccount"); },
  get left() { return translate("accountList.left"); },
  get high_access() { return translate("accountList.highAccess"); },
  get no_mfa() { return translate("accountList.noMfa"); },
  get mfa_unknown() { return translate("accountList.mfaUnknown"); },
  get no_person() { return translate("accountList.noPerson"); },
  get ended() { return translate("accountList.ended"); },
};

/** The counts over the list, what needs a look first; the open accounts are the list itself. Accounts without a person are counted only when there are any. */
const COUNTS: readonly { show: AccountFilter; count: keyof SystemAccountSummary }[] = [
  { show: "left", count: "left" },
  { show: "no_mfa", count: "noMfa" },
  { show: "mfa_unknown", count: "mfaUnknown" },
  { show: "high_access", count: "highAccess" },
  { show: "no_person", count: "noPerson" },
  { show: "ended", count: "ended" },
];

/** Whose account it is, else what the system calls it: a group, its name, or its login. */
function accountTitle(account: SystemAccount): string {
  return account.person?.displayName ?? unnamedMembers(account)?.kind ?? account.displayName ?? account.account;
}

/** The account's login where the row's name does not tell it: it is neither the title nor the person's own email. */
function otherLogin(account: SystemAccount): string | null {
  const group = unnamedMembers(account);
  if (group) return group.isId ? truncateMiddle(group.name) : group.name;
  return account.account === accountTitle(account) || account.account.toLowerCase() === account.person?.email?.toLowerCase()
    ? null : account.account;
}

/** What the system says about two-factor sign-in. That it says nothing is a fact of its own and never reads as "off" or "on". */
function mfaText(account: SystemAccount): string {
  if (account.mfa === null) return translate("accountList.unknown");
  return translate(account.mfa ? "accountList.mfaOn" : "accountList.mfaOff");
}

/** The first roles or groups the system states and how many more there are; an account can be in dozens of groups. */
function rolesText({ roles }: SystemAccount): string {
  if (roles.length === 0) return translate("accountList.roleUnknown");
  const more = roles.length - SHOWN_ROLES;
  return `${roles.slice(0, SHOWN_ROLES).join(", ")}${more > 0 ? ` +${inlineCount(more)}` : ""}`;
}

/** The one thing to notice at the end of a row: access left open for someone who is gone, that nobody is known to hold it, or how the access ended. */
function AccountMark({ account }: { account: SystemAccount }) {
  const { t } = useTranslation("people");
  if (account.state === "open") {
    if (!account.person) return <StatusMark form="plain" label={t("accountList.noPerson")} />;
    return account.person.leftOn ? <StatusMark form="attention" label={t("accountList.personLeft")} /> : null;
  }
  return (
    <StatusMark form={account.state === "unlisted" && account.person?.leftOn ? "attention" : "plain"} label={t(`accountList.${account.state}`)}
      detail={account.endedAt ? <DateText value={account.endedAt} /> : undefined} />
  );
}

/**
 * The Accounts tab (DESIGN.md pattern 1, register, as one-column list rows): every account the connected systems list,
 * by person, with its role, its two-factor sign-in and whether the access ended, the summary counts and filters in the
 * URL, and an account's peek over the list.
 */
export default function AccountList({
  access,
  route,
  onNavigate,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
}) {
  const { t } = useTranslation("people");
  const narrow = useIsNarrow();
  const query = useQuery(accountsPageQuery(access, { q: route.q, show: route.show, system: route.system, page: route.page }));
  const data = query.data;
  const accounts = data?.accounts ?? [];
  const sources = data?.sources ?? [];
  const searchBox = useDebouncedSearch(route.q, (committed) => onNavigate({ q: committed, ...FIRST_PAGE }), {
    discardOn: String(route.page),
  });
  const hasFilters = Boolean(route.q.trim()) || route.show !== "open" || route.system !== null;
  const clearFilters = () => onNavigate({ q: "", show: "open", system: null, ...FIRST_PAGE });
  const peekIndex = route.peek ? accounts.findIndex(({ id }) => id === route.peek) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });
  const hasMore = data ? data.page * data.pageSize < data.total : false;
  const countText = data
    ? data.total > accounts.length
      ? t("accountList.shown", { total: inlineCount(data.total), shown: inlineCount(accounts.length) })
      : t("accountList.total", { count: data.total, value: inlineCount(data.total) })
    : undefined;
  const showLogin = accounts.some(otherLogin);
  const isUnread = sources.length > 0 && sources.every(({ readAt, failed }) => !readAt && !failed);

  const columns: TableColumn<SystemAccount>[] = [{
    key: "account",
    header: t("accountList.person"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (account) => {
      const mfa = account.mfa === false ? <LateFact>{mfaText(account)}</LateFact> : mfaText(account);
      return (
        <RowSummary
          title={(
            <Link
              href={peopleHref({ ...route, peek: account.id })}
              aria-current={route.peek === account.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                open(account.id);
              }}
            >
              <PersonTitle name={accountTitle(account)} plain={account.person ? undefined : unnamedMembers(account) ? "group" : "person"} />
            </Link>
          )}
          status={<AccountMark account={account} />}
          columns={[
            { key: "system", size: "phrase", content: <Mark kind="connector" id={account.provider} inline lazy>{systemName(account.provider)}</Mark> },
            ...(showLogin ? [{ key: "login", size: "text" as const, content: <bdi>{otherLogin(account)}</bdi> }] : []),
            { key: "role", size: "phrase", content: <FactLines lines={[account.reach === "high" && t("accountList.highAccess"), <bdi key="roles">{account.roles.length > 0 ? rolesText(account) : t("accountList.roleNotStated")}</bdi>]} /> },
            { key: "mfa", size: "short", content: mfa },
          ]}
          meta={<InlineFacts items={[
            systemName(account.provider),
            otherLogin(account) && <bdi key="login">{otherLogin(account)}</bdi>,
            account.reach === "high" && t("accountList.highAccess"),
            <bdi key="roles">{rolesText(account)}</bdi>,
          ]} />}
          date={account.mfa === null ? t("accountList.mfaUnknown")
            : account.mfa ? t("accountList.mfaEnabled") : <LateFact>{t("accountList.noMfa")}</LateFact>}
        />
      );
    },
  }];

  return (
    <ContentStack>
      {data && data.summary.open + data.summary.ended > 0 && (
        <CountLinks
          aria-label={t("accountList.summary")}
          items={COUNTS.filter(({ count }) => count !== "noPerson" || data.summary.noPerson > 0).map(({ show, count }) => ({
            id: show,
            label: <Text color="secondary">{FILTER_LABELS[show]}</Text>,
            count: data.summary[count],
            href: peopleHref({ tab: "accounts", show }),
            isCurrent: route.show === show && !route.system && !route.q,
            onClick: (event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onNavigate({ ...FIRST_PAGE, q: "", system: null, show });
            },
          }))}
        />
      )}
      <FilterBar
        committedSearch={route.q}
        label={t("accountList.filter")}
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <TextInput
          label={t("accountList.search")}
          isLabelHidden
          placeholder={t("accountList.search")}
          type="search"
          startIcon="search"
          enterKeyHint="search"
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
        />
        {data?.historySince && (
          <MonthSelector month={null} since={data.historySince}
            onChange={(month) => onNavigate({ month, show: route.show === "high_access" ? route.show : "open", ...FIRST_PAGE })} />
        )}
        <FilterSelector
          label={t("accountList.show")}
          isLabelHidden
          options={ACCOUNT_FILTERS.map((value) => ({ value, label: FILTER_LABELS[value] }))}
          value={route.show}
          defaultValue="open"
          onChange={(value) => onNavigate({ show: ACCOUNT_FILTERS.find((filter) => filter === value) ?? "open", ...FIRST_PAGE })}
        />
        <FilterSelector
          label={t("accountList.system")}
          isLabelHidden
          options={[
            { value: EVERY_SYSTEM, label: t("accountList.everySystem") },
            ...sources.map(({ provider }) => ({ value: provider, label: systemName(provider) })),
          ]}
          value={route.system ?? EVERY_SYSTEM}
          defaultValue={EVERY_SYSTEM}
          onChange={(value) => onNavigate({ system: value === EVERY_SYSTEM ? null : value, ...FIRST_PAGE })}
        />
      </FilterBar>

      <SourceNotices sources={sources} />
      {query.isError && data && (
        <PageFailure kind="refresh" title={t("accountList.couldNotRefresh")} loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {query.isPending ? (
        <RegionSkeleton label={t("accountList.loading")} rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title={t("accountList.couldNotLoad")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : accounts.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label={t("peopleView.accounts")}
          data={accounts}
          idKey="id"
          columns={columns}
          factHeaders={[
            { key: "system", label: t("accountList.system") },
            ...(showLogin ? [{ key: "login", label: t("accountList.account") }] : []),
            { key: "role", label: t("accountList.role") },
            { key: "mfa", label: t("accountList.mfa") },
            { key: "status", label: t("accountList.state") },
          ]}
          isOneColumnList
          pagination={(
            <RecordPages label={t("accountList.pages")} page={route.page} hasMore={hasMore} isDisabled={query.isFetching}
              pageSize={data?.pageSize} itemCount={accounts.length}
              onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
          )}
        />
      ) : hasFilters || (data && data.total + data.summary.open + data.summary.ended > 0) ? (
        <EmptyState variant="no-results"
          action={<Button label={t("accountList.clearFilters")} variant="secondary" onClick={clearFilters} />}>
          {t("accountList.noMatch")}
        </EmptyState>
      ) : isUnread ? (
        <EmptyState variant="first-use" hint={t("accountList.waitingHint", { systems: systemsText(sources) })}>
          {t("accountList.waitingTitle")}
        </EmptyState>
      ) : (
        <EmptyState variant="first-use" hint={sources.length === 0 && (
          <Trans ns="people" i18nKey="accountList.emptyHint"
            components={{ connection: <TextLink href={workspaceHref("connectors")}>{null}</TextLink> }} />
        )}>
          {t("accountList.emptyTitle")}
        </EmptyState>
      )}

      {hasFilters && data && !query.isPlaceholderData && (
        <FilterFooter total={data.summary.open + data.summary.ended} matching={data.total}
          onClear={accounts.length ? clearFilters : undefined} />
      )}
      <OverlayPresence value={route.peek}>
        {() => (
          <AccountPeek
            access={access}
            account={accounts[peekIndex]}
            loading={query.isPending}
            onClose={() => open(null)}
            onPrevious={peekIndex > 0 ? () => open(accounts[peekIndex - 1]?.id ?? null) : undefined}
            onNext={peekIndex >= 0 && peekIndex < accounts.length - 1 ? () => open(accounts[peekIndex + 1]?.id ?? null) : undefined}
            hasNavigation={peekIndex >= 0 && accounts.length > 1}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}

const REACH_KEYS = {
  high: "accountList.reachHigh",
  usual: "accountList.reachUsual",
  unknown: "accountList.reachUnknown",
} as const satisfies Record<SystemAccount["reach"], string>;

function AccountPeek({ access, account, loading, onClose, onPrevious, onNext, hasNavigation }: {
  access: WorkspaceAccess;
  account: SystemAccount | undefined;
  loading: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
}) {
  const { t } = useTranslation("people");
  const group = account && unnamedMembers(account);
  return (
    <PeekPanel
      title={account ? group?.kind ?? account.account : t("accountList.account")}
      subtitle={account && systemName(account.provider)}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={account?.id}
    >
      {loading ? (
        <RegionSkeleton label={t("accountList.loading")} rows={6} />
      ) : !account ? (
        <PageFailure kind="denied" title={t("accountList.missing")} description={t("accountList.searchOrClear")} />
      ) : (
        <>
          <Facts placement="peek">
            <MetadataListItem label={t("accountList.person")}>
              {account.person
                ? (
                  <Person person={account.person} secondary={account.person.leftOn
                    ? <>{t("accountList.leftOn")} <DateText value={account.person.leftOn} /></>
                    : account.person.email}
                  nameContent={<TextLink href={personRecordHref(account.person.id)}>{account.person.displayName}</TextLink>} />
                )
                : <Text>{t(account.severalPeople ? "accountList.severalPeople" : "accountList.nobody")}</Text>}
            </MetadataListItem>
            <MetadataListItem label={t("accountList.state")}>
              {account.state !== "open"
                ? <AccountMark account={account} />
                : account.person?.leftOn
                  ? <StatusMark form="attention" label={t("accountList.stateOpen")} />
                  : <Text>{t("accountList.stateOpen")}</Text>}
            </MetadataListItem>
            {account.state === "unlisted" && (
              <MetadataListItem label={t("accountList.endedOn")}><Text>{t("accountList.endedUnclear")}</Text></MetadataListItem>
            )}
            {account.state === "blocked" && !account.endedAt && (
              <MetadataListItem label={t("accountList.endedOn")}><Text>{t("accountList.endedBefore")}</Text></MetadataListItem>
            )}
            <MetadataListItem label={t("accountList.mfa")}>
              {account.mfa === false
                ? <StatusMark form="attention" label={mfaText(account)} />
                : <Text>{mfaText(account)}</Text>}
            </MetadataListItem>
            <MetadataListItem label={t("accountList.role")}>
              <Text wordBreak="break-word">{account.roles.length > 0 ? <bdi>{account.roles.join(", ")}</bdi> : t("accountList.roleNotStated")}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("accountList.reach")}>
              <Text>{t(REACH_KEYS[account.reach])}</Text>
            </MetadataListItem>
            <MetadataListItem label={t(account.provider === CONSOLE_SIGN_IN_ONLY ? "accountList.lastConsoleSignIn" : "accountList.lastActivity")}>
              {account.lastActivity ? <DateText value={account.lastActivity} withTime /> : <Text>{t("accountList.notReported")}</Text>}
            </MetadataListItem>
            {group && (
              <MetadataListItem label={t("accountList.account")}>
                {group.isId ? <Identifier value={group.name} label={t("accountList.groupId")} /> : <Text wordBreak="break-word">{group.name}</Text>}
              </MetadataListItem>
            )}
            {account.email && account.email !== account.account && (
              <MetadataListItem label={t("accountList.email")}><Text wordBreak="break-word">{account.email}</Text></MetadataListItem>
            )}
            <MetadataListItem label={t("accountList.firstListed")}><DateText value={account.firstListedAt} withTime /></MetadataListItem>
            <MetadataListItem label={t("accountList.lastListed")}><DateText value={account.lastListedAt} withTime /></MetadataListItem>
          </Facts>
          {account.historyId && <AccountHistory access={access} historyId={account.historyId} />}
        </>
      )}
    </PeekPanel>
  );
}
