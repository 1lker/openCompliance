import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { AccountStatus } from "../access-reviews/AccountStatus";
import { listText, memberRole, systemName } from "../access-reviews/accountText";
import { accessReviewsHref } from "../access-reviews/route";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { policyRecordHref } from "../policies/policyRoute";
import { isProgramRecordId } from "../program-scope/transport";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { inlineCount, translate } from "../i18n/people";
import { Actions, ContentStack, Facts, InlineFacts, ListRow, Page, PageFailure, RegisterTable, Rows, RowSummary, TightStack } from "../ui/layout";
import { formatDate } from "../ui/format";
import { ActionLink } from "../ui/layout/ActionLink";
import { OutcomeAttention, OutcomeBody, OutcomePanel, OutcomeSection } from "../ui/layout/OutcomePanel";
import { FactLines, LateFact } from "../ui/layout/RowFacts";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { Notice, RecordNotFound } from "../ui/states";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { SourceNotices, systemsText } from "./AccountParts";
import type { SystemAccount } from "./accountsTransport";
import MarkLeftDialog from "./MarkLeftDialog";
import { NewHireChanges } from "./NewHireChanges";
import NewHireChecklist from "./NewHireChecklist";
import { PeopleStatus } from "./PeopleStatus";
import { PersonActionDialogs, personActionItems, type PersonAction } from "./PersonActions";
import { roleLabels, sourceLabels } from "./personLabels";
import { PersonComputerStatement, PersonDevices, PersonScreening, PersonStanding, PersonTrainingRecords } from "./PersonParts";
import { accountsToCheck, isRemovedButListed, knownAccounts, personSentence, removalsToRecord, type KnownAccount } from "./personSentence";
import { newHirePeekQuery, personRecordQuery } from "./queries";
import { peopleHref } from "./route";
import type { PersonAccount, PersonRecord, PersonTask } from "./transport";
import RecordReturnDialog from "./RecordReturnDialog";
import UndoDepartureDialog from "./UndoDepartureDialog";
import { undoDepartureItem } from "./undoDepartureItem";

const TASKS_SECTION = "person-tasks";
const ACCOUNTS_SECTION = "person-accounts";
const TASK_STATE = { overdue: "overdue", open: "due", done: "complete" } as const satisfies Record<PersonTask["state"], string>;
const TASK_ORDER: Record<PersonTask["state"], number> = { overdue: 0, open: 1, done: 2 };

function TaskRows({ record }: { record: PersonRecord }) {
  const { t } = useTranslation("people");
  const tasks = [
    ...record.policies.map((task) => ({ task, kind: t("personRecord.policy"), href: policyRecordHref(task.id) })),
    ...record.trainings.map((task) => ({ task, kind: t("personRecord.training"), href: peopleHref({ tab: "trainings", peek: task.id }) })),
  ].sort((a, b) => TASK_ORDER[a.task.state] - TASK_ORDER[b.task.state]);
  if (tasks.length === 0) return <Text color="secondary">{t("personRecord.noTasks")}</Text>;
  return (
    <Rows aria-label={t("personRecord.tasks")}>
      {tasks.map(({ task, kind, href }) => (
        <ListRow
          key={href}
          title={<bdi>{task.title}</bdi>}
          href={href}
          wrapMeta
          meta={<InlineFacts items={[
            kind,
            task.state !== "done" && task.dueOn && <>{t("leaverPeek.due")} <DateText value={task.dueOn} /></>,
          ]} />}
          status={<PeopleStatus kind="training" state={TASK_STATE[task.state]}
            detail={task.state === "done" && task.doneOn ? <DateText value={task.doneOn} /> : undefined} />}
        />
      ))}
    </Rows>
  );
}

function accountSystem(account: PersonAccount): string {
  return account.provider ? systemName(account.provider) : account.systemName;
}

/** What the account may do, as its access review shows it: a connected system states its roles as groups. */
function heldRole({ source, role, groups }: PersonAccount): ReactNode {
  const held = source === "workspace_members" && role ? memberRole(role) : role ?? groups?.join(", ");
  return held ? <bdi>{held}</bdi> : null;
}

/** What the system says now that the reader should notice: how the access ended, or that it is open although the person left. */
function listedState(account: SystemAccount): { label: string; endedAt: string | null } | null {
  if (account.state === "open") return account.person?.leftOn ? { label: translate("accountList.stateOpen"), endedAt: null } : null;
  return { label: translate(`accountList.${account.state}`), endedAt: account.endedAt };
}

/** The account in the Accounts tab, which holds everything its system states about it. */
function listedHref({ id, provider, account, state }: SystemAccount): string {
  return peopleHref({ tab: "accounts", show: state === "open" || state === "unlisted" ? "open" : "ended", system: provider, q: account, peek: id });
}

/** The login and the role the access review recorded, where its system states others now. */
function reviewedOtherwise(listed: SystemAccount, reviewed: PersonAccount): ReactNode {
  const { account, role, groups } = reviewed;
  const then = role === null ? groups ?? [] : [role];
  const isSameRole = [...then].sort().join("\n") === [...listed.roles].sort().join("\n");
  const value = [
    account !== listed.account && account,
    !isSameRole && (then.join(", ") || translate("personRecord.roleUnknown")),
  ].filter(Boolean).join(", ");
  return value && <bdi>{translate("personRecord.inReview", { value })}</bdi>;
}

/** What a row says of one account, whether its connected system lists it or only an access review does. */
type AccountFacts = {
  system: ReactNode;
  login: ReactNode;
  high: ReactNode;
  roles: ReactNode;
  /** With its name for a line of facts, and without it under the column that names it. */
  mfa: { named: ReactNode; short: ReactNode };
  /** What the newest access review adds. */
  review: ReactNode[];
  status: ReactNode;
};

/** What a row says while nothing states whether the account uses MFA; an access review does not record it. */
const unknownMfa = () => ({ named: translate("accountList.mfaUnknown"), short: translate("accountList.unknown") });

function listedFacts(listed: SystemAccount, reviewed?: PersonAccount): AccountFacts {
  const state = listedState(listed);
  const isStillListed = isRemovedButListed({ key: listed.id, listed, reviewed });
  const ended = state?.endedAt ? <DateText value={state.endedAt} /> : undefined;
  const mfa = listed.mfa === null
    ? unknownMfa()
    : listed.mfa
      ? { named: translate("accountList.mfaEnabled"), short: translate("accountList.mfaOn") }
      : { named: <LateFact>{translate("accountList.noMfa")}</LateFact>, short: <LateFact>{translate("accountList.mfaOff")}</LateFact> };
  return {
    system: <Link href={listedHref(listed)}><Mark kind="connector" id={listed.provider} lazy>{systemName(listed.provider)}</Mark></Link>,
    login: <bdi>{listed.account}</bdi>,
    high: listed.reach === "high" && translate("accountList.highAccess"),
    roles: listed.roles.length > 0 ? <bdi>{listed.roles.join(", ")}</bdi> : translate("personRecord.roleUnknown"),
    mfa,
    review: [
      reviewed && reviewedOtherwise(listed, reviewed),
      isStillListed && reviewed?.removedOn && (
        <LateFact>
          {translate("personRecord.removalStillListed", { removed: formatDate(reviewed.removedOn), read: formatDate(listed.lastListedAt) })}
        </LateFact>
      ),
      reviewed && (
        <Link href={accessReviewsHref({ reviewId: reviewed.reviewId })} type="supporting" color="inherit">
          {translate("personRecord.reviewedAsOf")} <DateText value={reviewed.asOf} />
        </Link>
      ),
    ].filter(Boolean),
    // What the system says now, then what the review decided.
    status: (state || reviewed) && (
      <TightStack>
        {state && <StatusMark form={listed.state === "open" || (listed.state === "unlisted" && listed.person?.leftOn) ? "attention" : "plain"} label={state.label} detail={ended} />}
        {reviewed && <AccountStatus account={reviewed} />}
      </TightStack>
    ),
  };
}

function reviewedFacts(account: PersonAccount, closed: boolean): AccountFacts {
  const system = accountSystem(account);
  return {
    system: (
      <Link href={accessReviewsHref({ reviewId: account.reviewId })}>
        {account.provider ? <Mark kind="connector" id={account.provider} lazy>{system}</Mark> : <bdi>{system}</bdi>}
      </Link>
    ),
    // A workspace member's account is their member ID, which no screen shows.
    login: account.source !== "workspace_members" && <bdi>{account.account}</bdi>,
    high: null,
    roles: heldRole(account) ?? translate("personRecord.roleUnknown"),
    mfa: unknownMfa(),
    review: [<>{translate("personRecord.reviewedAsOf")} <DateText value={account.asOf} /></>],
    status: closed ? (
      <TightStack>
        <StatusMark form="plain" label={translate("undoDeparture.closedSince")} />
        <AccountStatus account={account} />
      </TightStack>
    ) : <AccountStatus account={account} />,
  };
}

type AccountRow = { key: string; facts: AccountFacts };

/** The accounts as columns: the system, the login with what the review adds, how far it reaches, and where it stands. */
function AccountTable({ accounts }: { accounts: readonly KnownAccount[] }) {
  const { t } = useTranslation("people");
  const rows: AccountRow[] = accounts.flatMap(({ key, listed, reviewed, closed }) => {
    const facts = listed ? listedFacts(listed, reviewed) : reviewed && reviewedFacts(reviewed, Boolean(closed));
    return facts ? [{ key, facts }] : [];
  });
  const columns: TableColumn<AccountRow>[] = [
    { key: "system", header: t("accountList.system"), width: proportional(3.4, { minWidth: 0 }), renderCell: ({ facts }) => facts.system },
    {
      key: "login", header: t("accountList.account"), width: proportional(4, { minWidth: 0 }),
      renderCell: ({ facts }) => <FactLines lines={[facts.login, facts.review.length > 0 && <InlineFacts items={facts.review} />]} />,
    },
    { key: "role", header: t("accountList.role"), width: proportional(3, { minWidth: 0 }), renderCell: ({ facts }) => <FactLines lines={[facts.high, facts.roles]} /> },
    { key: "mfa", header: t("accountList.mfa"), width: proportional(2, { minWidth: 0 }), renderCell: ({ facts }) => facts.mfa.short },
    // Most people have no account that waits for anything, and an empty column would say nothing.
    ...(rows.some(({ facts }) => facts.status)
      ? [{ key: "status", header: t("accountList.state"), width: proportional(2.6, { minWidth: 0 }), renderCell: ({ facts }: AccountRow) => facts.status }] : []),
  ];
  return (
    <RegisterTable
      aria-label={t("personRecord.accounts")}
      data={rows}
      idKey="key"
      columns={columns}
      narrowColumns={[{
        key: "account",
        header: t("accountList.account"),
        width: proportional(1),
        renderCell: ({ facts }) => (
          <RowSummary wrapFacts title={facts.system} status={facts.status}
            meta={<InlineFacts items={[facts.login, facts.high, facts.roles, facts.mfa.named, ...facts.review]} />} />
        ),
      }]}
    />
  );
}

/**
 * Every account known of the person, each once: as its connected system lists it now, with where it stands in the
 * newest access review, and those only a review lists. Says which systems could not be read and why an account may be missing.
 */
function Accounts({ record }: { record: PersonRecord }) {
  const { t } = useTranslation("people");
  const { person, reviewedSystems, systemSources, sharedEmail } = record;
  const known = knownAccounts(record);
  const isRead = systemSources.some(({ readAt }) => readAt);
  const isWaiting = !isRead && systemSources.length > 0 && systemSources.every(({ failed }) => !failed);
  const gap = !person.email ? t("personRecord.accountsNoEmail") : sharedEmail ? t("personRecord.accountsSharedEmail") : null;
  return (
    <ContentStack>
      <SourceNotices sources={systemSources} />
      {known.length > 0 ? (
        <AccountTable accounts={known} />
      ) : (
        <Text color="secondary">
          {t(isRead ? "personRecord.accountsNone" : reviewedSystems === 0 ? "personRecord.noReviews" : "personRecord.noAccounts")}
        </Text>
      )}
      {isWaiting && <Text color="secondary">{t("accountList.waitingHint", { systems: systemsText(systemSources) })}</Text>}
      {gap && <Text color="secondary">{gap}</Text>}
    </ContentStack>
  );
}

/** The person's onboarding steps, the same list as in the New hires panel, which is where a step is marked done. */
function Onboarding({ access, newHireId }: { access: WorkspaceAccess; newHireId: string }) {
  const { t } = useTranslation("people");
  const query = useQuery(newHirePeekQuery(access, newHireId));
  return (
    <OutcomeSection title={t("newHires.onboarding")}>
      {query.data ? (
        <ContentStack>
          <NewHireChecklist record={query.data} />
          {query.data.dateChanges.length + query.data.dismissals.length > 0 && <NewHireChanges record={query.data} />}
          <ActionLink isFlush href={peopleHref({ tab: "new-hires", peek: newHireId })} label={t("personRecord.openChecklist")} />
        </ContentStack>
      ) : query.isError ? (
        <PageFailure kind="load" title={t("personRecord.couldNotLoadChecklist")} isRetrying={query.isFetching} onRetry={() => void query.refetch()} />
      ) : <RegionSkeleton label={t("newHires.loadingOne")} rows={4} />}
    </OutcomeSection>
  );
}

/**
 * One person on their own page (DESIGN.md pattern 1, record detail): what they still owe and which access they hold,
 * then their policies and trainings, onboarding, accounts and devices. The side panel over the list shows the same
 * parts (`PersonParts`), so the two never disagree.
 */
export default function PersonRecordPage({ access, personId, onAccessChange }: {
  access: WorkspaceAccess;
  personId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("people");
  const { t: policyText } = useTranslation("policies-risks-checks");
  useOwnPageHeader(true);
  const [action, setAction] = useState<PersonAction | null>(null);
  const [departure, setDeparture] = useState<"mark" | "undo" | { leftOn: string; since: string | null } | null>(null);
  const isValidId = isProgramRecordId(personId);
  const query = useQuery({ ...personRecordQuery(access, personId), enabled: isValidId });
  const record = query.data;
  const failure = query.error;
  const isSignedOut = failure instanceof ControlScopeError || (failure instanceof ApiError && failure.status === 401);
  const onScopeError = (error: unknown) => onAccessChange(error instanceof ApiError ? error : undefined);
  useEffect(() => {
    if (isSignedOut) onScopeError(failure);
  }, [isSignedOut]);
  const isMissing = !isValidId || (failure instanceof ApiError && (failure.status === 404 || failure.status === 400));
  useRecordTitle(isMissing ? t("personRecord.notFound") : record?.person.displayName);

  const crumbs = (title: string) => (
    <Breadcrumbs label={t("peopleView.people")}>
      <BreadcrumbItem href={peopleHref()}>{t("peopleView.people")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );
  if (!record || isMissing) {
    const title = t("peopleList.person");
    if (!isMissing && (!query.isError || isSignedOut)) {
      return <PageSkeleton kind="record" hasOutcome label={t("peopleList.loadingPerson")} breadcrumbs={crumbs(title)} />;
    }
    return (
      <Page type="record" title={title} breadcrumbs={crumbs(title)}>
        {isMissing
          ? <RecordNotFound title={t("personRecord.notFound")} back={{ href: peopleHref(), label: t("personRecord.back") }} />
          : failure instanceof ApiError && failure.status === 403
            ? <PageFailure kind="denied" title={t("personRecord.denied")} />
            : <PageFailure kind="load" title={t("personRecord.couldNotLoad")} isRetrying={query.isFetching} onRetry={() => void query.refetch()} />}
      </Page>
    );
  }

  const { person, directoryPerson, hrActive } = record;
  const returnedOn = hrActive?.since;
  const startsOn = hrActive?.startsOn;
  const leftOn = directoryPerson.leftOn;
  const undoItem = undoDepartureItem(access, directoryPerson.appMembership, () => setDeparture("undo"));
  const actions = [
    ...personActionItems(person, setAction),
    person.active
      ? { label: policyText("ack.markLeft"), variant: "destructive" as const, onClick: () => setDeparture("mark") }
      : undoItem,
  ];
  const removals = removalsToRecord(record);
  const toCheck = accountsToCheck(record);
  const open = [
    // Someone who left has nothing to finish: what is open is the access they may still have.
    ...(toCheck > 0
      ? [{ key: "held", target: { sectionId: ACCOUNTS_SECTION }, label: t("personRecord.checkAccounts", { count: toCheck, value: inlineCount(toCheck) }) }]
      : []),
    ...(removals > 0
      ? [{ key: "removals", target: { sectionId: ACCOUNTS_SECTION }, label: t("personRecord.removalsOpen", { count: removals, value: inlineCount(removals) }) }]
      : []),
  ];

  return (
    <Page
      type="record"
      title={person.displayName}
      breadcrumbs={crumbs(person.displayName)}
      secondaryActions={<PageHeaderMenu label={t("peopleList.personActions")} items={actions} />}
      notice={query.isRefetchError ? (
        <PageFailure kind="refresh" title={t("personRecord.couldNotRefresh")} loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      ) : undefined}
      plainFacts
      leadFacts={[t("peopleList.status"), t("personRecord.email"), t("peopleList.manager")]}
      facts={(
        <Facts placement="page" items={[
          { label: t("peopleList.status"), value: <PersonStanding person={person} /> },
          { label: t("personRecord.email"), value: person.email ? <bdi>{person.email}</bdi> : t("personRecord.notRecorded") },
          { label: t("personRecord.department"), value: person.department ? <bdi>{person.department}</bdi> : t("personRecord.notRecorded") },
          {
            label: t("peopleList.manager"),
            value: person.active ? person.manager ? <Person person={person.manager} /> : t("peopleList.unassigned") : undefined,
          },
          { label: t("peopleList.accessRole"), value: person.memberRole ? roleLabels[person.memberRole] : undefined },
          { label: t("peopleList.source"), value: sourceLabels[person.source] },
          { label: t("peopleList.screening"), value: <PersonScreening person={person} /> },
          { label: t("peopleList.groups"), value: person.groups.length > 0 ? person.groups.map((group) => group.name).join(", ") : undefined },
        ]} />
      )}
      overlays={(
        <>
          <PersonActionDialogs access={access} person={person} action={action} onClose={() => setAction(null)} onScopeError={onScopeError} />
          <OverlayPresence value={departure}>
            {(form) => form === "mark"
              ? <MarkLeftDialog access={access} person={directoryPerson} onClose={() => setDeparture(null)}
                  onStale={() => void query.refetch()} onScopeError={onScopeError} />
              : form !== "undo"
              ? <RecordReturnDialog access={access} person={directoryPerson} leftOn={form.leftOn} since={form.since}
                  onClose={() => setDeparture(null)} onScopeError={onScopeError} />
              : <UndoDepartureDialog access={access} person={directoryPerson} membership={directoryPerson.appMembership}
                  closedRole={directoryPerson.closedRole} onClose={() => setDeparture(null)} onScopeError={onScopeError} />}
          </OverlayPresence>
        </>
      )}
    >
      <ContentStack>
        {hrActive && leftOn && (
          <Notice status="info"
            title={t(returnedOn ? "hrActive.since" : startsOn ? "hrActive.starts" : "hrActive.still", {
              count: hrActive.sources.length, source: listText(hrActive.sources), date: formatDate(returnedOn ?? startsOn ?? hrActive.readAt),
            })}
            description={[
              hrActive.leftSources.length > 0
                && t("hrActive.disagree", { count: hrActive.leftSources.length, source: listText(hrActive.leftSources) }),
              !returnedOn && !startsOn && undoItem.description,
            ].filter(Boolean).join(" ") || undefined}
            action={!startsOn && (
              <Actions>
                <Button label={t("recordReturn.recordReturn")} variant="secondary"
                  onClick={() => setDeparture({ leftOn, since: hrActive.since })} />
                {!returnedOn && !undoItem.isDisabled && <Button label={undoItem.label} variant="secondary" onClick={undoItem.onClick} />}
              </Actions>
            )} />
        )}
        <OutcomePanel isSlim {...personSentence(record)}>
          <OutcomeAttention items={open} />
        </OutcomePanel>
        <OutcomeBody>
          <OutcomeSection id={TASKS_SECTION} title={t("personRecord.tasks")}>
            <ContentStack>
              {person.excludedReason && <Text>{t("personRecord.excludedBecause", { reason: person.excludedReason })}</Text>}
              <TaskRows record={record} />
            </ContentStack>
          </OutcomeSection>
          <PersonTrainingRecords isPage access={access} personId={person.id} hasEmail={person.email !== null} />
          {record.newHireId && <Onboarding access={access} newHireId={record.newHireId} />}
          <OutcomeSection id={ACCOUNTS_SECTION} title={t("personRecord.accounts")}>
            <Accounts record={record} />
          </OutcomeSection>
          <PersonDevices isPage access={access} personId={person.id} />
          <PersonComputerStatement isPage access={access} personId={person.id} />
        </OutcomeBody>
      </ContentStack>
    </Page>
  );
}
