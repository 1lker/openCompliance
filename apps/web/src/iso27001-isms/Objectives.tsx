import { formatCount } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { EmptyState, ItemLines, PageFailure, Region, RegisterTable, TableRowButton, TightStack } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { DueText } from "../ui/status/DueText";
import { ReadinessText } from "../ui/status/ReadinessText";
import ObjectiveDrawer from "./ObjectiveDrawer";
import { invalidateObjectiveQueries, ismsObjectivesQuery } from "./queries";
import type { IsmsObjective } from "./transport";

/** The objectives' name wherever the tab lists or opens them, with the clause that asks for them. */
export const OBJECTIVES_HEADING_ID = "isms-objectives";

function objectiveLifecycleState(status: Exclude<IsmsObjective["status"], "met">) {
  return status === "active" ? ("active" as const) : ("retired" as const);
}

/** The Clause 6.2 objectives as their own view of the clauses tab: the list, and for an operator, add and edit. */
export default function Objectives({ access, canManageObjectives, onAccessChange }: {
  access: WorkspaceAccess;
  canManageObjectives: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [drawerMode, setDrawerMode] = useState<{ kind: "create" } | { kind: "edit"; objective: IsmsObjective } | null>(
    null,
  );

  const objectivesQuery = useQuery(ismsObjectivesQuery(access, true));

  const objectives = objectivesQuery.data ?? [];

  const objectiveColumns: TableColumn<IsmsObjective>[] = [
    {
      key: "title",
      header: t("objective"),
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (obj) => (
        <ItemLines
          lead={canManageObjectives ? (
            <TableRowButton label={obj.title} onClick={() => setDrawerMode({ kind: "edit", objective: obj })} />
          ) : obj.title}
          body={(
            <TightStack>
              <Text>{obj.description}</Text>
              <Text color="secondary">{t("measuredBy", { measurementMethod: obj.measurementMethod })}</Text>
            </TightStack>
          )}
        />
      ),
    },
    {
      key: "status",
      header: t("status"),
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (obj) => (
        obj.status === "met"
          ? <ReadinessText state="met" />
          : <RegisterLifecycle kind="record" state={objectiveLifecycleState(obj.status)} />
      ),
    },
    {
      key: "owner",
      header: t("owner"),
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (obj) => <Person person={obj.owner} operator={obj.ownerActive} inline />,
    },
    {
      key: "targetOn",
      header: t("targetDate"),
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (obj) => obj.overdue ? <DueText date={obj.targetOn} state="overdue" /> : <DateText value={obj.targetOn} />,
    },
    {
      key: "controls",
      header: t("linkedControls"),
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (obj) => (
        <Text hasTabularNumbers>
          {t("controlCount", { count: obj.linkedControlIds.length, length: formatCount(obj.linkedControlIds.length) })}
        </Text>
      ),
    },
  ];

  const narrowObjectiveColumns: TableColumn<IsmsObjective>[] = [
    {
      key: "title",
      header: t("objective"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (obj) => (
        <ItemLines
          lead={canManageObjectives ? (
            <TableRowButton label={obj.title} onClick={() => setDrawerMode({ kind: "edit", objective: obj })} />
          ) : obj.title}
          supporting={(
            <TightStack>
              {obj.status === "met"
                ? <ReadinessText state="met" size="supporting" />
                : <RegisterLifecycle kind="record" state={objectiveLifecycleState(obj.status)} size="supporting" />}
              <Person person={obj.owner} operator={obj.ownerActive} size="supporting" inline />
              {obj.overdue ? (
                <DueText date={obj.targetOn} state="overdue" size="supporting" />
              ) : (
                <Text type="supporting" color="secondary"><Trans ns="incidents-actions-registers" i18nKey="target" components={{ date: <DateText value={obj.targetOn} /> }} /></Text>
              )}
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {t("controlCount", { count: obj.linkedControlIds.length, length: formatCount(obj.linkedControlIds.length) })}
              </Text>
            </TightStack>
          )}
          body={(
            <TightStack>
              <Text>{obj.description}</Text>
              <Text color="secondary">{t("measuredBy", { measurementMethod: obj.measurementMethod })}</Text>
            </TightStack>
          )}
        />
      ),
    },
  ];

  const addObjectiveButton = canManageObjectives ? (
    <Button
      label={t("addObjective")}
      variant={objectives.length === 0 ? "primary" : "secondary"}
      onClick={(event) => {
        event.currentTarget.focus();
        setDrawerMode({ kind: "create" });
      }}
    />
  ) : undefined;

  return (
    <>
    <Region
      title={t("informationSecurityObjectives62")}
      headingId={OBJECTIVES_HEADING_ID}
      isFocusTarget
      actions={objectives.length > 0 ? addObjectiveButton : undefined}
    >
      {objectivesQuery.isLoading && !objectivesQuery.data ? (
        <RegionSkeleton label={t("loadingISMSObjectives")} rows={3} />
      ) : objectivesQuery.isError && !objectivesQuery.data ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadISMSObjectives")}
          onRetry={() => void objectivesQuery.refetch()}
        />
      ) : (
        <RegisterTable<IsmsObjective>
          kind="records"
          aria-label={t("clause62ISMSObjectives")}
          data={objectives}
          idKey="id"
          columns={objectiveColumns}
          narrowColumns={narrowObjectiveColumns}
          emptyState={(
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("addAClause62ObjectiveWith")}
              action={addObjectiveButton}
            >
              {t("noISMSObjectivesRecordedYet")}</EmptyState>
          )}
        />
      )}
    </Region>

    <OverlayPresence value={drawerMode}>
      {(activeMode) => (
        <ObjectiveDrawer
          key={activeMode.kind === "edit" ? activeMode.objective.id : "create"}
          access={access}
          existing={activeMode.kind === "edit" ? activeMode.objective : null}
          onSaved={(_saved, message) => {
            setDrawerMode(null);
            invalidateObjectiveQueries(queryClient, access);
            toast.done(message);
          }}
          onClose={() => setDrawerMode(null)}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
    </>
  );
}
