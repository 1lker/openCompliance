import { Trans, useTranslation } from "react-i18next";
import { inlineCount } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, InlineFacts, ListRow, PageFailure, RecordPages, Region, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import { askForStatements, type PersonStatement } from "./computerStatements";
import { platformLabels } from "./deviceSettings";
import { peopleKeys, statementsPageQuery } from "./queries";
import { personRecordHref } from "./route";
import { openAnswers, StatedAnswersMark } from "./statedSettings";

/** The facts of one person's answers: the system, when they stated it, and the answers the mark only counts. */
export function StatementFacts({ entry }: { entry: PersonStatement }) {
  const { statement } = entry;
  if (!statement) return null;
  return (
    <InlineFacts items={[
      platformLabels[statement.platform],
      <Trans key="stated" ns="people" i18nKey="ownComputer.statedOn" components={{ date: <DateText value={statement.statedAt} /> }} />,
      ...openAnswers(statement),
    ]} />
  );
}

/** What the person answered, or that they have not yet. */
export function StatementMark({ entry }: { entry: PersonStatement }) {
  const { t } = useTranslation("people");
  return entry.statement ? <StatedAnswersMark statement={entry.statement} /> : <StatusMark form="plain" label={t("ownComputer.notStated")} />;
}

/** The day the first or the next statement is due; nothing for somebody who is no longer asked. */
export function StatementDue({ entry }: { entry: PersonStatement }) {
  const { t } = useTranslation("people");
  return entry.dueOn
    ? <DueText date={entry.dueOn} state={entry.overdue ? "overdue" : "none"} prefix={t(entry.statement ? "ownComputer.renewBy" : "ownComputer.due")} size="supporting" />
    : null;
}

/**
 * On the Devices tab, under the devices that device managers report: what people without a managed computer state about
 * their own, those with something to follow up first, and the switch that asks them.
 */
export function StatedComputers({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("people");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [confirming, setConfirming] = useState<"ask" | "stop" | null>(null);
  const query = useQuery(statementsPageQuery(access, { person: null, page }));
  const data = query.data;
  const saving = useMutation({
    mutationFn: (action: "ask" | "stop") => askForStatements(access, action === "ask", withRequestTimeout(new AbortController().signal)),
    onSuccess: (_, action) => {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.statements(access) });
      setPage(1);
      setConfirming(null);
      toast.done(t(action === "ask" ? "ownComputer.asking" : "ownComputer.stopped"));
    },
  });
  const show = (action: "ask" | "stop") => {
    saving.reset();
    setConfirming(action);
  };
  return (
    <Region
      title={t("ownComputer.stated")}
      description={t("ownComputer.ownWord")}
      isDescriptionShown
      actions={data && (data.asking
        ? <Button label={t("ownComputer.stop")} variant="secondary" onClick={() => show("stop")} />
        : <Button label={t("ownComputer.ask")} variant="secondary" onClick={() => show("ask")} />)}
    >
      {query.isPending ? <RegionSkeleton label={t("ownComputer.loading")} rows={3} />
        : !data ? <PageFailure kind="load" title={t("ownComputer.couldNotLoad")} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
          : (
            <ContentStack>
              {query.isError && (
                <PageFailure kind="refresh" title={t("ownComputer.couldNotLoad")} loadedAt={query.dataUpdatedAt || undefined}
                  isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
              )}
              {data.people.length > 0 ? (
                <Rows aria-label={t("ownComputer.stated")}>
                  {data.people.map((entry) => (
                    <ListRow
                      key={entry.person.id}
                      wrapMeta
                      title={<bdi>{entry.person.displayName}</bdi>}
                      href={personRecordHref(entry.person.id)}
                      meta={<StatementFacts entry={entry} />}
                      date={<StatementDue entry={entry} />}
                      status={<StatementMark entry={entry} />}
                    />
                  ))}
                </Rows>
              ) : <Text as="p" color="secondary">{t(data.asking ? "ownComputer.nobodyToAsk" : "ownComputer.hint")}</Text>}
              {data.total > data.pageSize && (
                <RecordPages label={t("ownComputer.pages")} page={data.page} hasMore={data.page * data.pageSize < data.total}
                  isDisabled={query.isFetching} pageSize={data.pageSize} itemCount={data.people.length} onChange={setPage} />
              )}
              {data.withoutAccount > 0 && (
                <Text as="p" color="secondary">
                  {t("ownComputer.withoutAccount", { count: data.withoutAccount, value: inlineCount(data.withoutAccount) })}
                </Text>
              )}
            </ContentStack>
          )}
      <OverlayPresence value={confirming}>
        {(action) => (
          <ConfirmDialog
            title={t(action === "ask" ? "ownComputer.askQuestion" : "ownComputer.stopQuestion")}
            description={t(action === "ask" ? "ownComputer.askConsequence" : "ownComputer.stopConsequence")}
            actionLabel={t(action === "ask" ? "ownComputer.ask" : "ownComputer.stop")}
            actionVariant="primary"
            isBusy={saving.isPending}
            error={saving.isError ? t("ownComputer.couldNotChange") : undefined}
            onClose={() => setConfirming(null)}
            onConfirm={() => saving.mutate(action)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
