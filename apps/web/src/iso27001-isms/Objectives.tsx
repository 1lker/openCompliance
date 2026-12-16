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
import { LifecycleText } from "../ui/status/LifecycleText";
import { ReadinessText } from "../ui/status/ReadinessText";
import ObjectiveDrawer from "./ObjectiveDrawer";
import { invalidateObjectiveQueries, ismsObjectivesQuery } from "./queries";
import type { IsmsObjective } from "./transport";

/** The objectives' name wherever the tab lists or opens them, with the clause that asks for them. */
export const OBJECTIVES_LABEL = "Information security objectives (6.2)";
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
      header: "Objective",
      width: proportional(2.6, { minWidth: 0 }),
      renderCell: (obj) => (
        <ItemLines
          lead={canManageObjectives ? (
            <TableRowButton label={obj.title} onClick={() => setDrawerMode({ kind: "edit", objective: obj })} />
          ) : obj.title}
          body={(
            <TightStack>
              <Text>{obj.description}</Text>
              <Text color="secondary">Measured by: {obj.measurementMethod}</Text>
            </TightStack>
          )}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (obj) => (
        obj.status === "met"
          ? <ReadinessText state="met" />
          : <LifecycleText kind="record" state={objectiveLifecycleState(obj.status)} />
      ),
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (obj) => <Person person={obj.owner} operator={obj.ownerActive} inline />,
    },
    {
      key: "targetOn",
      header: "Target date",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (obj) => <DateText value={obj.targetOn} />,
    },
    {
      key: "controls",
      header: "Linked controls",
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (obj) => (
        <Text hasTabularNumbers>
          {obj.linkedControlIds.length} {obj.linkedControlIds.length === 1 ? "control" : "controls"}
        </Text>
      ),
    },
  ];

  const narrowObjectiveColumns: TableColumn<IsmsObjective>[] = [
    {
      key: "title",
      header: "Objective",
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
                : <LifecycleText kind="record" state={objectiveLifecycleState(obj.status)} size="supporting" />}
              <Text type="supporting" color="secondary">
                Target <DateText value={obj.targetOn} />
              </Text>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {obj.linkedControlIds.length} {obj.linkedControlIds.length === 1 ? "control" : "controls"}
              </Text>
            </TightStack>
          )}
          body={(
            <TightStack>
              <Text>{obj.description}</Text>
              <Text color="secondary">Measured by: {obj.measurementMethod}</Text>
            </TightStack>
          )}
        />
      ),
    },
  ];

  const addObjectiveButton = canManageObjectives ? (
    <Button
      label="Add objective"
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
      title={OBJECTIVES_LABEL}
      headingId={OBJECTIVES_HEADING_ID}
      isFocusTarget
      actions={objectives.length > 0 ? addObjectiveButton : undefined}
    >
      {objectivesQuery.isLoading && !objectivesQuery.data ? (
        <RegionSkeleton label="Loading ISMS objectives" rows={3} />
      ) : objectivesQuery.isError && !objectivesQuery.data ? (
        <PageFailure
          kind="load"
          title="Could not load ISMS objectives"
          onRetry={() => void objectivesQuery.refetch()}
        />
      ) : (
        <RegisterTable<IsmsObjective>
          kind="records"
          aria-label="Clause 6.2 ISMS objectives"
          data={objectives}
          idKey="id"
          columns={objectiveColumns}
          narrowColumns={narrowObjectiveColumns}
          emptyState={(
            <EmptyState
              variant="first-use"
              placement="region"
              hint="Add a Clause 6.2 objective with how it is measured, who owns it, and when it is targeted."
              action={addObjectiveButton}
            >
              No ISMS objectives recorded yet
            </EmptyState>
          )}
        />
      )}
    </Region>

    <OverlayPresence value={drawerMode}>
      {(activeMode) => (
        <ObjectiveDrawer
          key={activeMode.kind === "edit" ? `${activeMode.objective.id}:${activeMode.objective.revision}` : "create"}
          access={access}
          existing={activeMode.kind === "edit" ? activeMode.objective : null}
          onSaved={(_saved, message) => {
            setDrawerMode(null);
            invalidateObjectiveQueries(queryClient, access);
            toast.done(message);
          }}
          onReload={() => void objectivesQuery.refetch()}
          onClose={() => setDrawerMode(null)}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
    </>
  );
}
