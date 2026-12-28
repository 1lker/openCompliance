import { useTranslation } from "react-i18next";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { useActionToast } from "../ui/feedback";
import { EmptyState, InlineFacts, PageFailure, RegisterTable, RowSummary } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { reviewers, ReviewersCell } from "./AccessReviewList";
import { accessReviewKeys, accessReviewSchedulesQuery } from "./queries";
import { canListNobody, ReviewSystems } from "./ReviewSystems";
import { systemLabel } from "./systems";
import { stopAccessReviewSchedule, type AccessReviewSchedule } from "./transport";

/** DESIGN.md pattern 1 (register list): the access reviews that repeat, when each starts next, and Stop repeating. */
export default function AccessReviewSchedules({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("access-reviews");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(accessReviewSchedulesQuery(access));
  const [stopping, setStopping] = useState<AccessReviewSchedule | null>(null);
  const failure = query.error;
  const refused = failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
  useLayoutEffect(() => {
    if (refused) onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [refused]);

  const stop = useMutation({
    mutationFn: (id: string) => stopAccessReviewSchedule(access, id, withRequestTimeout()),
    onSuccess: (schedules) => {
      queryClient.setQueryData(accessReviewKeys.schedules(access), schedules);
      setStopping(null);
      toast.done(t("stopped"));
    },
    onError: (error) => {
      if (error instanceof ControlScopeError) onAccessChange();
      else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
    },
  });

  const columns: TableColumn<AccessReviewSchedule>[] = [{
    key: "schedule",
    header: t("review"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (schedule) => {
      const { failed } = schedule;
      const unreadable = schedule.failedProviders.map(systemLabel).join(", ");
      // Why it did not start is read whole, on as many lines as it takes.
      const reason = unreadable
        ? t(schedule.failedProviders.every(canListNobody) ? "unreadableOrEmpty" : "unreadable", { systems: unreadable })
        : failed ? t("startFailedRetrying") : undefined;
      const interval = t(`repeats.${schedule.interval}`);
      const systems = schedule.source === "connected" ? schedule.providers.map(systemLabel).join(", ") : t("workspaceMembers");
      const facts = [interval, systems, reviewers(schedule)];
      // A review that could not start is tried again, so its day is one that passed.
      const day = <DateText value={schedule.nextOn} />;
      const date = failed ? <LateFact>{day}</LateFact> : day;
      return (
        <RowSummary
          title={<Text><bdi>{schedule.systemName}</bdi></Text>}
          status={failed ? <StatusMark form="attention" label={t("notStarted")} /> : undefined}
          meta={<InlineFacts items={facts} />}
          metaTitle={facts.join(", ")}
          date={<>{failed ? t("due") : t("next")} {date}</>}
          columns={[
            { key: "interval", size: "text", content: interval },
            { key: "systems", size: "reason", content: <ReviewSystems source={schedule.source} providers={schedule.providers} /> },
            { key: "reviewer", size: "person", content: <ReviewersCell review={schedule} /> },
            { key: "date", size: "date", content: date },
          ]}
          stackedDetail={reason}
          columnsDetail={reason}
          menu={(
            <MoreMenu
              alignment="end"
              label={t("actions", { name: schedule.systemName })}
              items={[{ label: t("stopRepeating"), onClick: () => { stop.reset(); setStopping(schedule); } }]}
            />
          )}
          keepsMenuSlot
        />
      );
    },
  }];
  const factHeaders = [
    { key: "interval", label: t("repeat") },
    { key: "systems", label: t("systems") },
    { key: "reviewer", label: t("reviewer") },
    { key: "date", label: t("nextReview") },
  ];

  if (!query.data) {
    return failure && !refused
      ? <PageFailure kind="load" title={t("schedulesFailed")} onRetry={() => void query.refetch()} />
      : <RegionSkeleton label={t("loadingSchedules")} />;
  }
  return (
    <>
      {query.data.length === 0 ? (
        <EmptyState headingLevel={2} variant="first-use" hint={t("repeatingHint")}>{t("noRepeating")}</EmptyState>
      ) : (
        <RegisterTable kind="records" aria-label={t("repeating")} data={query.data} idKey="id" columns={columns} factHeaders={factHeaders} isOneColumnList />
      )}
      <ConfirmDialog
        cancelLabel={t("cancel")}
        isOpen={stopping !== null}
        title={t("confirmStop", { name: stopping?.systemName ?? "" })}
        description={t("stopEffect")}
        actionLabel={t("stopRepeating")}
        isBusy={stop.isPending}
        error={stop.isError ? t("stopFailed") : undefined}
        onClose={() => { if (!stop.isPending) setStopping(null); }}
        onConfirm={() => { if (stopping) stop.mutate(stopping.id); }}
      />
    </>
  );
}
