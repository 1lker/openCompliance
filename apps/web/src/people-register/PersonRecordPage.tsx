import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { AccountStatus } from "../access-reviews/AccountStatus";
import { memberRole, systemName } from "../access-reviews/accountText";
import { accessReviewsHref } from "../access-reviews/route";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { policyRecordHref } from "../policies/policyRoute";
import { isProgramRecordId } from "../program-scope/transport";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { inlineCount } from "../i18n/people";
import { ContentStack, Facts, InlineFacts, ListRow, Page, PageFailure, Rows } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { OutcomeAttention, OutcomeBody, OutcomePanel, OutcomeSection } from "../ui/layout/OutcomePanel";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import MarkLeftDialog from "./MarkLeftDialog";
import { NewHireChanges } from "./NewHireChanges";
import NewHireChecklist from "./NewHireChecklist";
import { PeopleStatus } from "./PeopleStatus";
import { PersonActionDialogs, personActionItems, type PersonAction } from "./PersonActions";
import { roleLabels, sourceLabels } from "./personLabels";
import { PersonDevices, PersonScreening, PersonStanding, PersonTrainingRecords } from "./PersonParts";
import { isHeld, personSentence } from "./personSentence";
import { newHirePeekQuery, personRecordQuery } from "./queries";
import { peopleHref } from "./route";
import type { PersonAccount, PersonRecord, PersonTask } from "./transport";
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

/** The accounts the newest access review of each system lists, and why an account may be missing from them. */
function Accounts({ record }: { record: PersonRecord }) {
  const { t } = useTranslation("people");
  const { person, accounts, reviewedSystems, sharedEmail } = record;
  const gap = !person.email ? t("personRecord.accountsNoEmail") : sharedEmail ? t("personRecord.accountsSharedEmail") : null;
  return (
    <ContentStack>
      {accounts.length > 0 ? (
        <Rows aria-label={t("personRecord.accounts")}>
          {accounts.map((account, index) => (
            <ListRow
              key={`${account.reviewId}:${index}`}
              title={<bdi>{accountSystem(account)}</bdi>}
              href={accessReviewsHref({ reviewId: account.reviewId })}
              wrapMeta
              meta={<InlineFacts items={[
                // A workspace member's account is their member ID, which no screen shows.
                account.source !== "workspace_members" && <bdi>{account.account}</bdi>,
                heldRole(account) ?? t("personRecord.roleUnknown"),
                <>{t("personRecord.reviewedAsOf")} <DateText value={account.asOf} /></>,
              ]} />}
              status={<AccountStatus account={account} />}
            />
          ))}
        </Rows>
      ) : (
        <Text color="secondary">{t(reviewedSystems === 0 ? "personRecord.noReviews" : "personRecord.noAccounts")}</Text>
      )}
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
  const [departure, setDeparture] = useState<"mark" | "undo" | null>(null);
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

  const { person, directoryPerson, accounts } = record;
  const actions = [
    ...personActionItems(person, setAction),
    person.active
      ? { label: policyText("ack.markLeft"), variant: "destructive" as const, onClick: () => setDeparture("mark") }
      : undoDepartureItem(access, directoryPerson.appMembership, () => setDeparture("undo")),
  ];
  const removals = accounts.filter((account) => account.state === "removal_open").length;
  const held = accounts.filter(isHeld).length;
  const open = [
    // Someone who left has nothing to finish: what is open is the access they may still have.
    ...(!person.active && held > removals
      ? [{ key: "held", target: { sectionId: ACCOUNTS_SECTION }, label: t("personRecord.checkAccounts", { count: held - removals, value: inlineCount(held - removals) }) }]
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
              : <UndoDepartureDialog access={access} person={directoryPerson} membership={directoryPerson.appMembership}
                  closedRole={directoryPerson.closedRole} onClose={() => setDeparture(null)} onScopeError={onScopeError} />}
          </OverlayPresence>
        </>
      )}
    >
      <ContentStack>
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
        </OutcomeBody>
      </ContentStack>
    </Page>
  );
}
