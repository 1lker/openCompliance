import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { workspaceHref } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  ItemLines,
  PageFailure,
  Region,
  RegisterTable,
  RowHoverActions,
  TableRowButton,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { ReadinessText } from "../ui/status/ReadinessText";
import ObjectiveDrawer from "./ObjectiveDrawer";
import { invalidateObjectiveQueries, ismsObjectivesQuery } from "./queries";
import { ISO27001_PACK_KEY, iso27001Href, type Iso27001Route, type Iso27001Section } from "./route";
import type { ClauseMetric, ClauseRegisterLink, IsmsClauseStatus, IsmsObjective } from "./transport";

const ROLE_METRIC_SINGULAR: Record<string, [string, string]> = {
  role_operators: ["Operator", "Operators"],
  role_reviewers: ["Reviewer", "Reviewers"],
  role_testers: ["Tester", "Testers"],
  role_participants: ["Participant", "Participants"],
};

export function formatClauseMetric(metric: ClauseMetric): string {
  if (metric.key === "risk_method_documented") {
    return metric.count > 0 ? "Risk assessment method: Documented" : "Risk assessment method: Not documented";
  }
  return `${metric.label}: ${metric.count}`;
}

/** Formats a clause's metrics, folding real workspace role counts onto the `Workspace members` line. */
function formatClauseMetricLines(metrics: readonly ClauseMetric[]): { key: string; text: string }[] {
  const roleParts = metrics
    .filter((metric) => Object.hasOwn(ROLE_METRIC_SINGULAR, metric.key) && metric.count > 0)
    .map((metric) => {
      const [singular, plural] = ROLE_METRIC_SINGULAR[metric.key]!;
      return `${metric.count} ${metric.count === 1 ? singular : plural}`;
    });
  const lines: { key: string; text: string }[] = [];
  for (const metric of metrics) {
    if (Object.hasOwn(ROLE_METRIC_SINGULAR, metric.key)) continue;
    if (metric.key === "active_members_total" && roleParts.length > 0) {
      lines.push({
        key: metric.key,
        text: `${metric.label}: ${metric.count} (${roleParts.join(", ")})`,
      });
    } else {
      lines.push({ key: metric.key, text: formatClauseMetric(metric) });
    }
  }
  return lines;
}

function clauseLinkHref(clause: string, link: ClauseRegisterLink): string {
  if (link.view === "iso27001-isms") {
    const section = link.section === "soa"
      || link.section === "risks"
      || link.section === "clauses"
      || link.section === "traceability"
      || link.section === "gaps"
      ? (link.section as Iso27001Section)
      : "overview";
    return iso27001Href({ section });
  }
  if (link.view === "evidence-documents") {
    return workspaceHref("evidence", { section: "documents" });
  }
  if (link.view === "program-scope") return workspaceHref("program-scope");
  if (link.view === "policies") return workspaceHref("policies");
  if (link.view === "members") return workspaceHref("members");
  if (link.view === "risk-register") return workspaceHref("risk-register");
  if (link.view === "controls") return workspaceHref("controls");
  if (link.view === "internal-audits") {
    return clause === "10"
      ? workspaceHref("internal-audits", { section: "corrective-actions" })
      : workspaceHref("internal-audits");
  }
  return workspaceHref("overview");
}

function objectiveLifecycleState(status: Exclude<IsmsObjective["status"], "met">) {
  return status === "active" ? ("active" as const) : ("retired" as const);
}

export default function ClausesSection({
  access,
  clauses,
  canManageObjectives,
  onNavigate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  clauses: readonly IsmsClauseStatus[];
  canManageObjectives: boolean;
  onNavigate: (next: Partial<Iso27001Route>, replace?: boolean) => void;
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
            <TableRowButton
              onClick={(event) => {
                event.currentTarget.focus();
                setDrawerMode({ kind: "edit", objective: obj });
              }}
            >
              {obj.title}
            </TableRowButton>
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
    ...(canManageObjectives ? [{
      key: "actions",
      header: "Actions",
      width: pixel(48),
      align: "end" as const,
      renderCell: (obj: IsmsObjective) => (
        <RowHoverActions>
          <MoreMenu
            label={`Actions for ${obj.title}`}
            alignment="end"
            items={[{
              label: "Edit",
              onClick: () => setDrawerMode({ kind: "edit", objective: obj }),
            }]}
          />
        </RowHoverActions>
      ),
    }] : []),
  ];

  const narrowObjectiveColumns: TableColumn<IsmsObjective>[] = [
    {
      key: "title",
      header: "Objective",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (obj) => (
        <ItemLines
          lead={canManageObjectives ? (
            <TableRowButton
              onClick={(event) => {
                event.currentTarget.focus();
                setDrawerMode({ kind: "edit", objective: obj });
              }}
            >
              {obj.title}
            </TableRowButton>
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
    ...(canManageObjectives ? [{
      key: "actions",
      header: "Actions",
      width: pixel(48),
      align: "end" as const,
      renderCell: (obj: IsmsObjective) => (
        <RowHoverActions>
          <MoreMenu
            label={`Actions for ${obj.title}`}
            alignment="end"
            items={[{
              label: "Edit",
              onClick: () => setDrawerMode({ kind: "edit", objective: obj }),
            }]}
          />
        </RowHoverActions>
      ),
    }] : []),
  ];

  function renderClauseLinks(clause: IsmsClauseStatus, supporting = false) {
    return clause.links.map((link) => {
      const href = clauseLinkHref(clause.clause, link);
      const isInternalSection = link.view === "iso27001-isms" && link.section;
      return (
        <Text key={`${clause.clause}:${link.view}:${link.section ?? ""}`} type={supporting ? "supporting" : undefined}>
          <Link
            href={href}
            type={supporting ? "inherit" : undefined}
            color="inherit"
            onClick={isInternalSection
              ? (event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  onNavigate({ section: link.section as Iso27001Section });
                }
              : undefined}
          >
            {link.label} ({link.count})
          </Link>
        </Text>
      );
    });
  }

  const clauseColumns: TableColumn<IsmsClauseStatus>[] = [
    {
      key: "clause",
      header: "Clause",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (clause) => (
        <Text weight="semibold">Clause {clause.clause} — {clause.title}</Text>
      ),
    },
    {
      key: "status",
      header: "Status",
      width: pixel(148),
      renderCell: (clause) => (
        clause.readinessState ? (
          <TightStack>
            <ReadinessText state={clause.readinessState} />
            {clause.readinessState === "not_met" && (
              <Text type="supporting" color="secondary">
                <Link href={packHref(ISO27001_PACK_KEY, clause.clause)} type="inherit" color="inherit">
                  View requirement
                </Link>
              </Text>
            )}
          </TightStack>
        ) : <Text color="secondary">—</Text>
      ),
    },
    {
      key: "metrics",
      header: "Live metrics",
      width: proportional(2.0, { minWidth: 0 }),
      renderCell: (clause) => (
        <TightStack>
          {formatClauseMetricLines(clause.metrics).map((line) => (
            <Text key={line.key} hasTabularNumbers>
              {line.text}
            </Text>
          ))}
        </TightStack>
      ),
    },
    {
      key: "registers",
      header: "Registers",
      width: proportional(1.3, { minWidth: 0 }),
      renderCell: (clause) => (
        clause.links.length > 0
          ? <TightStack>{renderClauseLinks(clause)}</TightStack>
          : <Text color="secondary">—</Text>
      ),
    },
  ];

  const narrowClauseColumns: TableColumn<IsmsClauseStatus>[] = [
    {
      key: "clause",
      header: "Clause",
      renderCell: (clause) => (
        <ItemLines
          lead={`Clause ${clause.clause} — ${clause.title}`}
          supporting={(
            <TightStack>
              {clause.readinessState && <ReadinessText state={clause.readinessState} size="supporting" />}
              {clause.readinessState === "not_met" && (
                <Text type="supporting" color="secondary">
                  <Link href={packHref(ISO27001_PACK_KEY, clause.clause)} type="inherit" color="inherit">
                    View requirement
                  </Link>
                </Text>
              )}
              {renderClauseLinks(clause, true)}
            </TightStack>
          )}
          body={clause.metrics.length > 0 ? (
            <TightStack>
              {formatClauseMetricLines(clause.metrics).map((line) => (
                <Text key={line.key} hasTabularNumbers>
                  {line.text}
                </Text>
              ))}
            </TightStack>
          ) : undefined}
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
      <ContentStack as="section" aria-label="Clauses 4 to 10">
        <RegisterTable<IsmsClauseStatus>
          kind="records"
          aria-label="ISO 27001 Clauses 4 to 10"
          data={clauses}
          idKey="clause"
          columns={clauseColumns}
          narrowColumns={narrowClauseColumns}
          verticalAlign="top"
          hasHover={false}
        />
      </ContentStack>

      <Region
        title="Clause 6.2 information security objectives"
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
                isCompact
                headingLevel={3}
                title="No ISMS objectives recorded yet"
                description="Add a Clause 6.2 objective with how it is measured, who owns it, and when it is targeted."
                actions={addObjectiveButton}
              />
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
