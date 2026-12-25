import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { listText, systemName, unnamedMembers } from "../access-reviews/accountText";
import { inlineCount, translate } from "../i18n/people";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  EmptyState,
  Facts,
  FilterBar,
  FilterFooter,
  FilterSelector,
  FoldedRows,
  InlineFacts,
  Notice,
  PageFailure,
  RecordPages,
  RegisterTable,
  RowSummary,
  TightStack,
} from "../ui/layout";
import { PersonTitle } from "../ui/layout/RowFacts";
import { TextLink } from "../ui/layout/TextLink";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { AccountHistory } from "./AccountHistory";
import type { AccountFilter, PastAccount, PastAccountsPage } from "./accountsTransport";
import { monthText, MonthSelector } from "./MonthSelector";
import { pastAccountsQuery } from "./queries";
import { peopleHref, personRecordHref, type PeopleRoute } from "./route";

const FIRST_PAGE = { page: 1, peek: null } as const;
const EVERY_SYSTEM = "all";
/** What a past month can be narrowed to: the other filters ask about today. */
const PAST_FILTERS = ["open", "high_access"] as const satisfies readonly AccountFilter[];

/** The group or domain the account stands for, whose members the system does not name. */
function groupOf({ account, provider }: PastAccount) {
  return account === null ? null : unnamedMembers({ account, provider });
}

function pastTitle(account: PastAccount): string {
  return account.person?.displayName ?? groupOf(account)?.kind ?? account.displayName ?? account.account ?? translate("accountHistory.erased");
}

function rolesText({ account, roles }: PastAccount): string {
  if (account === null) return translate("accountHistory.rolesErased");
  return roles.length > 0 ? roles.join(", ") : translate("accountList.roleUnknown");
}

/** The first and the last read that listed the account like this. Neither says when it began or ended. */
function SeenText({ account }: { account: PastAccount }) {
  const { t } = useTranslation("people");
  const from = formatDate(account.firstReadAt);
  if (account.current) return t("accountHistory.seenSince", { from });
  const until = formatDate(account.lastReadAt);
  return from === until ? t("accountHistory.seenOn", { date: from }) : t("accountHistory.seenBetween", { from, until });
}

/** What the month's list cannot say: systems and AWS accounts first read later, and times without a complete read. Those with the same dates share a line. */
function unknownTimes(page: PastAccountsPage, month: string): { systems: number; gaps: string[]; since: string[] } {
  type Lines = Map<string, { names: Set<string>; line: (systems: string) => string }>;
  const missing: Lines = new Map();
  const first: Lines = new Map();
  const providers = new Set<string>();
  const add = (lines: Lines, key: string, provider: string, line: (systems: string) => string, name = systemName(provider)) => {
    const known = lines.get(key);
    if (known) known.names.add(name);
    else lines.set(key, { names: new Set([name]), line });
  };
  // A system whose reads no longer listed an account was read all the same.
  for (const { provider } of [...page.gaps, ...page.unread]) providers.add(provider);
  for (const { provider, from, until } of page.gaps) {
    const start = formatDate(from);
    const end = until && formatDate(until);
    add(missing, `gap ${start} ${end ?? ""}`, provider, (systems) => (end
      ? translate("accountHistory.notRead", { from: start, until: end, systems })
      : translate("accountHistory.notReadSince", { from: start, systems })));
  }
  for (const [key, uncertain] of [["accountsUnread", page.unread], ["accountsUnlisted", page.unlisted]] as const) {
    for (const { provider, since, accounts } of uncertain) {
      add(missing, `${key} ${provider} ${since}`, provider, (systems) => translate(`accountHistory.${key}`, {
        count: accounts, value: inlineCount(accounts), date: formatDate(since), systems,
      }));
    }
  }
  const starts = [
    ...page.systems.map(({ provider, since }) => ({ provider, since, name: systemName(provider) })),
    ...page.awsAccounts.map(({ id, since }) => ({ provider: "aws", since, name: translate("accountHistory.awsAccount", { id }) })),
  ];
  // The latest first read last: about those systems the month says the least.
  for (const { provider, since, name } of starts.sort((one, other) => one.since.localeCompare(other.since))) {
    if (since <= `${month}-01T00:00:00Z`) continue;
    const date = formatDate(since);
    providers.add(provider);
    add(first, date, provider, (systems) => translate("accountHistory.knownFrom", { date, systems }), name);
  }
  const texts = (lines: Lines) => [...lines.values()].map(({ names, line }) => line(listText([...names])));
  return { systems: providers.size, gaps: texts(missing), since: texts(first) };
}

/**
 * The Accounts tab for a past month (DESIGN.md pattern 1, register, as one-column list rows): what the connected
 * systems said about each account then, with the reads that said so, and what nobody knows about the month above it.
 */
export default function PastAccountList({ access, route, month, onNavigate }: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  /** Such as `2026-05`. */
  month: string;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
}) {
  const { t } = useTranslation("people");
  const narrow = useIsNarrow();
  const onlyHigh = route.show === "high_access";
  const query = useQuery(pastAccountsQuery(access, { month, q: route.q, onlyHigh, system: route.system, page: route.page }));
  const data = query.data;
  const accounts = data?.accounts ?? [];
  const systems = data?.systems ?? [];
  const searchBox = useDebouncedSearch(route.q, (committed) => onNavigate({ q: committed, ...FIRST_PAGE }), {
    discardOn: `${month} ${route.page}`,
  });
  const hasFilters = Boolean(route.q.trim()) || onlyHigh || route.system !== null;
  const clearFilters = () => onNavigate({ q: "", show: "open", system: null, ...FIRST_PAGE });
  const peekIndex = route.peek ? accounts.findIndex(({ id }) => id === route.peek) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });
  const countText = data ? t("accountHistory.entries", { count: data.total, value: inlineCount(data.total) }) : undefined;
  const unknown = data ? unknownTimes(data, month) : { systems: 0, gaps: [], since: [] };
  // When every system was read, the first thing that is not known is the title.
  const [unknownTitle, ...unknownLines] = unknown.systems > 0
    ? [t("accountHistory.partlyKnown", { count: unknown.systems, value: inlineCount(unknown.systems), month: monthText(month) }), ...unknown.gaps]
    : unknown.gaps;
  const hasBlocked = accounts.some((account) => account.blocked);
  const since = systems.map((system) => system.since).sort()[0] ?? null;

  const columns: TableColumn<PastAccount>[] = [{
    key: "account",
    header: t("accountList.person"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (account) => (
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
            <PersonTitle name={pastTitle(account)} plain={account.person ? undefined : groupOf(account) ? "group" : "person"} />
          </Link>
        )}
        status={account.blocked ? <StatusMark form="plain" label={t("accountList.blocked")} /> : null}
        statusSize={hasBlocked ? undefined : "none"}
        columns={[
          { key: "system", size: "detail", content: <Mark kind="connector" id={account.provider} inline lazy>{systemName(account.provider)}</Mark> },
          { key: "role", size: "detail", content: <InlineFacts items={[account.reach === "high" && t("accountList.highAccess"), <bdi key="roles">{rolesText(account)}</bdi>]} /> },
          { key: "seen", size: "time", content: <SeenText account={account} /> },
        ]}
        meta={<InlineFacts items={[
          systemName(account.provider),
          account.reach === "high" && t("accountList.highAccess"),
          <bdi key="roles">{rolesText(account)}</bdi>,
        ]} />}
        date={<SeenText account={account} />}
      />
    ),
  }];

  return (
    <ContentStack>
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
        <MonthSelector month={month} since={since} onChange={(next) => onNavigate({ month: next, ...FIRST_PAGE })} />
        <FilterSelector
          label={t("accountHistory.access")}
          isLabelHidden
          options={PAST_FILTERS.map((value) => ({
            value, label: t(value === "open" ? "accountHistory.everyAccount" : "accountList.highAccess"),
          }))}
          value={onlyHigh ? "high_access" : "open"}
          defaultValue="open"
          onChange={(value) => onNavigate({ show: value === "high_access" ? value : "open", ...FIRST_PAGE })}
        />
        <FilterSelector
          label={t("accountList.system")}
          isLabelHidden
          options={[
            { value: EVERY_SYSTEM, label: t("accountList.everySystem") },
            ...systems.map(({ provider }) => ({ value: provider, label: systemName(provider) })),
          ]}
          value={route.system ?? EVERY_SYSTEM}
          defaultValue={EVERY_SYSTEM}
          onChange={(value) => onNavigate({ system: value === EVERY_SYSTEM ? null : value, ...FIRST_PAGE })}
        />
      </FilterBar>

      {query.isError && data ? (
        <PageFailure kind="refresh" title={t("accountHistory.couldNotRefresh")} loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      ) : unknownTitle && (
        <Notice status="info" title={unknownTitle}>
          {unknownLines.length + unknown.since.length > 0 && (
            <TightStack>
              {unknownLines.map((line) => <Text key={line}>{line}</Text>)}
              {unknown.since.length > 0 && (
                <FoldedRows label={t("accountHistory.showDetails")}>
                  <TightStack>{unknown.since.map((line) => <Text key={line}>{line}</Text>)}</TightStack>
                </FoldedRows>
              )}
            </TightStack>
          )}
        </Notice>
      )}
      {query.isPending ? (
        <RegionSkeleton label={t("accountList.loading")} rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title={t("accountHistory.couldNotLoad")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : accounts.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label={t("accountHistory.inMonth", { month: monthText(month) })}
          data={accounts}
          idKey="id"
          columns={columns}
          factHeaders={[
            { key: "system", label: t("accountList.system") },
            { key: "role", label: t("accountList.role") },
            { key: "seen", label: t("accountHistory.seen") },
            ...(hasBlocked ? [{ key: "status", label: t("accountList.state") }] : []),
          ]}
          isOneColumnList
          pagination={(
            <RecordPages label={t("accountList.pages")} page={route.page} hasMore={data ? data.page * data.pageSize < data.total : false}
              isDisabled={query.isFetching} pageSize={data?.pageSize} itemCount={accounts.length}
              onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
          )}
        />
      ) : hasFilters || (data && data.unfiltered > 0) ? (
        <EmptyState variant="no-results"
          action={<Button label={t("accountList.clearFilters")} variant="secondary" onClick={clearFilters} />}>
          {t("accountList.noMatch")}
        </EmptyState>
      ) : (
        <EmptyState variant="no-results"
          action={<Button label={t("accountHistory.showNow")} variant="secondary" onClick={() => onNavigate({ month: null, ...FIRST_PAGE })} />}>
          {t("accountHistory.nothingKnown", { month: monthText(month) })}
        </EmptyState>
      )}

      {hasFilters && data && !query.isPlaceholderData && (
        <FilterFooter total={data.unfiltered} matching={data.total} onClear={accounts.length ? clearFilters : undefined} />
      )}
      <OverlayPresence value={route.peek}>
        {() => (
          <PastAccountPeek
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

function PastAccountPeek({ access, account, loading, onClose, onPrevious, onNext, hasNavigation }: {
  access: WorkspaceAccess;
  account: PastAccount | undefined;
  loading: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
}) {
  const { t } = useTranslation("people");
  const group = account && groupOf(account);
  return (
    <PeekPanel
      title={account ? group?.kind ?? account.account ?? t("accountHistory.erased") : t("accountList.account")}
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
              {account.person ? (
                <Person person={account.person} secondary={account.person.leftOn
                  ? <>{t("accountList.leftOn")} <DateText value={account.person.leftOn} /></>
                  : account.person.email}
                nameContent={<TextLink href={personRecordHref(account.person.id)}>{account.person.displayName}</TextLink>} />
              ) : (
                <Text>{t(account.account === null ? "accountHistory.erasedHint"
                  : account.severalPeople ? "accountList.severalPeople" : "accountList.nobody")}</Text>
              )}
            </MetadataListItem>
            {group && (
              <MetadataListItem label={t("accountList.account")}>
                {group.isId ? <Identifier value={group.name} label={t("accountList.groupId")} /> : <Text wordBreak="break-word">{group.name}</Text>}
              </MetadataListItem>
            )}
            {account.email && account.email !== account.account && (
              <MetadataListItem label={t("accountList.email")}><Text wordBreak="break-word">{account.email}</Text></MetadataListItem>
            )}
          </Facts>
          <AccountHistory access={access} historyId={account.id} />
        </>
      )}
    </PeekPanel>
  );
}
