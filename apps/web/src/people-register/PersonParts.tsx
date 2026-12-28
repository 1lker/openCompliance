import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineFacts, ListRow, PageFailure, Rows, RowSummary } from "../ui/layout";
import { OutcomeSection } from "../ui/layout/OutcomePanel";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { ConnectorTrainingState } from "./ConnectorTrainingState";
import { deviceName, osText } from "./DeviceList";
import { DeviceSettingsMark } from "./deviceSettings";
import { deviceKey } from "./devicesTransport";
import { PeopleStatus } from "./PeopleStatus";
import { EarlierAnswers } from "./statedSettings";
import { StatementDue, StatementFacts, StatementMark } from "./StatedComputers";
import { devicesPageQuery, statementsPageQuery, personTrainingRecordsQuery } from "./queries";
import { peopleHref } from "./route";
import type { RegisterPerson } from "./transport";

/** A titled part of a person: a block in the side panel, a section on the person's own page. */
function PersonBlock({ isPage, title, children }: { isPage: boolean; title: string; children: ReactNode }) {
  return isPage
    ? <OutcomeSection title={title}><ContentStack>{children}</ContentStack></OutcomeSection>
    : <PeekBlock title={title}>{children}</PeekBlock>;
}

/** The email address and department under a person's name; when the department wraps, no dot starts its line. */
export function contactLine({ email, department }: Pick<RegisterPerson, "email" | "department">): ReactNode {
  return email || department ? <InlineFacts items={[email, department]} /> : undefined;
}

/** Whether the person works here, since when or until when. */
export function PersonStanding({ person }: { person: RegisterPerson }) {
  const { t } = useTranslation("people");
  return person.active
    ? <PeopleStatus kind="directory_person" state="active" detail={<>{t("peopleList.since")} <DateText value={person.joinedOn} /></>} />
    : <PeopleStatus kind="directory_person" state="left" detail={person.leftOn ? <DateText value={person.leftOn} /> : undefined} />;
}

/** The latest recorded background screening. */
export function PersonScreening({ person }: { person: RegisterPerson }) {
  return person.screening === "completed" && person.screeningCompletedOn
    ? <PeopleStatus kind="screening" state="completed" detail={<DateText value={person.screeningCompletedOn} />} />
    : <PeopleStatus kind="screening" state={person.screening} />;
}

/**
 * What connected training tools hold for the person, read when the panel opens. Nothing while no tool is connected;
 * otherwise the records, or one sentence on why there are none. It stands last, so nothing under it moves when it loads.
 */
export function PersonTrainingRecords({ isPage = false, access, personId, hasEmail }: {
  isPage?: boolean;
  access: WorkspaceAccess;
  personId: string;
  hasEmail: boolean;
}) {
  const { t } = useTranslation("people");
  const query = useQuery(personTrainingRecordsQuery(access, personId));
  const data = query.data;
  if (query.isError && !data) {
    return (
      <PersonBlock isPage={isPage} title={t("peopleList.trainingToolRecords")}>
        <PageFailure kind="load" title={t("peopleList.couldNotLoadTrainingRecords")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      </PersonBlock>
    );
  }
  if (!data || data.collections.length === 0) return null;
  const unfinished = data.collections.filter((collection) => !collection.complete).map((collection) => collection.source);
  return (
    <PersonBlock isPage={isPage} title={t("peopleList.trainingToolRecords")}>
      {data.records.length > 0 ? (
        <Rows aria-label={t("peopleList.trainingToolRecords")}>
          {data.records.map((record, index) => (
            <ListRow
              wrapMeta
              key={`${record.source}-${record.contentName ?? ""}-${record.completedOn ?? ""}-${index}`}
              title={<Text><bdi>{record.contentName ?? record.source}</bdi></Text>}
              status={<ConnectorTrainingState record={record} />}
              meta={<InlineFacts items={[
                record.contentName ? record.source : null,
                record.completedOn ? <DateText key="on" value={record.completedOn} /> : null,
              ]} />}
            />
          ))}
        </Rows>
      ) : !hasEmail ? (
        <Text color="secondary">{t("peopleList.trainingRecordsNoEmail")}</Text>
      ) : data.sharedEmail ? (
        <Text color="secondary">{t("peopleList.trainingRecordsSharedEmail")}</Text>
      ) : unfinished.length === 0 ? (
        <Text color="secondary">{t("peopleList.trainingRecordsNone", { source: data.collections.map((collection) => collection.source).join(", ") })}</Text>
      ) : null}
      {unfinished.length > 0 && hasEmail && !data.sharedEmail && (
        <Text color="secondary">{t("peopleList.trainingRecordsIncomplete", { source: unfinished.join(", ") })}</Text>
      )}
    </PersonBlock>
  );
}

/** What the person states about their own computer, under their managed devices and never among them; nothing when they are not asked. */
export function PersonComputerStatement({ isPage = false, access, personId }: { isPage?: boolean; access: WorkspaceAccess; personId: string }) {
  const { t } = useTranslation("people");
  const query = useQuery(statementsPageQuery(access, { person: personId, page: 1 }));
  const entry = query.data?.people[0];
  if (!entry && !(isPage && query.isError)) return null;
  return (
    <PersonBlock isPage={isPage} title={t("ownComputer.personTitle")}>
      {entry ? (
        <>
          <RowSummary
            wrapFacts
            title={t("ownComputer.computer")}
            status={<StatementMark entry={entry} />}
            meta={<StatementFacts entry={entry} />}
            date={<StatementDue entry={entry} />}
          />
          <EarlierAnswers statements={entry.earlier} />
        </>
      ) : <PageFailure kind="load" title={t("ownComputer.couldNotLoad")} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />}
    </PersonBlock>
  );
}

/** A person's managed devices in their peek, each linking to its own peek on the Devices tab; the panel says nothing when they have none, their own page does. */
export function PersonDevices({ isPage = false, access, personId }: { isPage?: boolean; access: WorkspaceAccess; personId: string }) {
  const { t } = useTranslation("people");
  const query = useQuery(devicesPageQuery(access, { q: "", standing: "all", person: personId, page: 1 }));
  const devices = query.data?.devices ?? [];
  if (devices.length === 0) {
    if (!isPage || query.isPending) return null;
    return (
      <PersonBlock isPage title={t("peopleList.devices")}>
        {query.isError
          ? <PageFailure kind="load" title={t("personRecord.couldNotLoadDevices")} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
          : <Text color="secondary">{t("personRecord.noDevices")}</Text>}
      </PersonBlock>
    );
  }
  return (
    <PersonBlock isPage={isPage} title={t("peopleList.devices")}>
      <ContentStack>
        {devices.map((device) => (
          <RowSummary
            wrapFacts
            key={deviceKey(device)}
            title={<Link href={peopleHref({ tab: "devices", peek: deviceKey(device) })}><bdi>{deviceName(device)}</bdi></Link>}
            status={<DeviceSettingsMark device={device} />}
            meta={<InlineFacts items={[osText(device), device.source]} />}
          />
        ))}
      </ContentStack>
    </PersonBlock>
  );
}
