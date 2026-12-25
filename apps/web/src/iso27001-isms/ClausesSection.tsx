import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, type MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { workspaceHref } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import { isOneOf } from "../shared/decoders";
import { Facts, ListRow, RowGoEnd, Rows, TightStack } from "../ui/layout";
import { AsideSection, AsideSections } from "../ui/layout/AsideSection";
import { ParentViewLink } from "../ui/layout/ArrivalBackLink";
import { TextLink } from "../ui/layout/TextLink";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { ReadinessText } from "../ui/status/ReadinessText";
import { StatusMark } from "../ui/status/StatusMark";
import Objectives, { OBJECTIVES_HEADING_ID } from "./Objectives";
import { ismsObjectivesQuery } from "./queries";
import { kinds, registers, type Kind } from "./registerApi";
import Registers, { REGISTER_HEADING_ID } from "./Registers";
import { ISO27001_PACK_KEY, iso27001Href, type Iso27001NavigateOptions, type Iso27001Route, type Iso27001Section } from "./route";
import type { ClauseMetric, ClauseRegisterLink, IsmsClauseStatus } from "./transport";

/** The `tab` value of the objectives' view, beside the six register kinds. */
const OBJECTIVES_VIEW = "objectives";
/** The clauses whose documented information each register holds; a register no clause names is listed after them. */
const REGISTER_CLAUSES: Record<string, readonly Kind[]> = {
  "4": ["context", "parties"],
  "5": ["roles"],
  "7": ["roles"],
  "9": ["metrics"],
};
const OBJECTIVES_CLAUSE = "6";
const otherRegisters = kinds.filter(kind => !Object.values(REGISTER_CLAUSES).some(list => list.includes(kind)));

const roleMetrics = new Set(["role_operators", "role_reviewers", "role_testers", "role_participants"]);

/** Counts of work that waits on someone: marked and first among the clause's facts while they are not zero. */
const ACTION_METRICS = new Set([
  "required_policies_missing",
  "treatment_items_open",
  "treatment_items_overdue",
  "nonconformities_open",
  "nonconformities_overdue",
]);

/** A metric that asks for action: a count of waiting work above zero, or a risk assessment method not yet documented. */
function needsAction(metric: ClauseMetric): boolean {
  return metric.key === "risk_method_documented" ? metric.count === 0 : ACTION_METRICS.has(metric.key) && metric.count > 0;
}

/** A clause's metrics as label and value, with the workspace's role counts folded into its `Workspace members` fact. */
function clauseMetricFacts(metrics: readonly ClauseMetric[]): { label: string; value: string }[] {
  const roleParts = metrics
    .filter((metric) => roleMetrics.has(metric.key) && metric.count > 0)
    .map((metric) => {
      return translate(metric.key, { count: metric.count, total: formatCount(metric.count) });
    });
  const facts: { label: string; value: string }[] = [];
  for (const metric of metrics) {
    if (roleMetrics.has(metric.key)) continue;
    if (metric.key === "risk_method_documented") {
      facts.push({ label: translate("riskAssessmentMethod"), value: metric.count > 0 ? translate("documented") : translate("notDocumented") });
    } else if (metric.key === "active_members_total" && roleParts.length > 0) {
      facts.push({ label: translate(`metric_${metric.key}`, { defaultValue: metric.label }), value: translate("membersAndRoles", { total: formatCount(metric.count), roles: roleParts.join(", ") }) });
    } else {
      facts.push({ label: translate(`metric_${metric.key}`, { defaultValue: metric.label }), value: formatCount(metric.count) });
    }
  }
  return facts;
}

function isSection(value: string | null | undefined): value is Iso27001Section {
  return value === "soa" || value === "risks" || value === "clauses" || value === "traceability" || value === "gaps";
}

function clauseLinkHref(clause: string, link: ClauseRegisterLink): string {
  if (link.view === "iso27001-isms") {
    return iso27001Href({ section: isSection(link.section) ? link.section : "overview" });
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

/** The cleared register state a view of the tab opens with, so one register's search never follows into the next. */
function viewRoute(register: string | null) {
  return { section: "clauses" as const, register, page: 0, peek: null, q: null, state: null };
}

/** What a zero says for the links whose count leaves records out, such as retired ones or a draft. */
const EMPTY_LINK_WORDS: Record<string, "clauseNoneActive" | "clauseNoneApproved" | "clauseNoSnapshot" | "clauseNoMitigation"> = {
  "program-scope": "clauseNoneActive",
  policies: "clauseNoneActive",
  controls: "clauseNoneActive",
  "risk-register": "clauseNoneActive",
  "iso27001-register": "clauseNoneActive",
  "iso27001-isms:soa": "clauseNoneApproved",
  "iso27001-isms:risks": "clauseNoSnapshot",
  "iso27001-isms:traceability": "clauseNoMitigation",
};

/** A link's count; a zero says in words what was counted, so it never reads as an all-clear or as "nothing exists". */
function linkCount(link: ClauseRegisterLink | undefined): number | string | undefined {
  if (link?.count !== 0) return link?.count;
  return translate(EMPTY_LINK_WORDS[link.view] ?? EMPTY_LINK_WORDS[`${link.view}:${link.section}`] ?? "clauseNoneYet");
}

function rowId(clause: string, view: string) {
  return `isms-clause-${clause}-${view}`;
}

export default function ClausesSection({
  access,
  route,
  clauses,
  canManageObjectives,
  onNavigate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: Iso27001Route;
  clauses: readonly IsmsClauseStatus[];
  canManageObjectives: boolean;
  onNavigate: (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const register = canManageObjectives && isOneOf(kinds, route.register) ? route.register : null;
  const view = register ?? (route.register === OBJECTIVES_VIEW ? OBJECTIVES_VIEW : null);
  const objectivesQuery = useQuery(ismsObjectivesQuery(access, true));

  // A view opened from a row, or left through its way back, replaces what the tab shows: focus follows to the new
  // view's heading, or back to the row it was opened from, which also brings it into sight.
  const focusNext = useRef<string | null>(null);
  const openedFrom = useRef<string | null>(null);
  useEffect(() => {
    const id = focusNext.current;
    focusNext.current = null;
    if (!id) return;
    const target = document.getElementById(id);
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: "center" });
  }, [view]);

  function open(next: string, from: string) {
    openedFrom.current = from;
    focusNext.current = next === OBJECTIVES_VIEW ? OBJECTIVES_HEADING_ID : REGISTER_HEADING_ID;
    onNavigate(viewRoute(next));
  }

  if (view) {
    return (
      <TightStack>
        <ParentViewLink
          label={t("clauses410")}
          href={iso27001Href(viewRoute(null))}
          onNavigateBack={(event: MouseEvent) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            focusNext.current = openedFrom.current;
            onNavigate(viewRoute(null));
          }}
        />
        {register ? (
          <Registers access={access} kind={register} route={route} onNavigate={onNavigate} onAccessChange={onAccessChange} />
        ) : (
          <Objectives access={access} canManageObjectives={canManageObjectives} onAccessChange={onAccessChange} />
        )}
      </TightStack>
    );
  }

  function registerRow(clause: string, kind: Kind, links: readonly ClauseRegisterLink[]) {
    const id = rowId(clause, kind);
    return (
      <ListRow
        key={kind}
        titleId={id}
        title={registers[kind].label}
        href={iso27001Href(viewRoute(kind))}
        onActivate={() => open(kind, id)}
        status={<RowGoEnd count={linkCount(links.find(link => link.view === "iso27001-register" && link.section === kind))} />}
      />
    );
  }

  function clauseRows(clause: IsmsClauseStatus) {
    const rows = clause.links.filter(link => link.view !== "iso27001-register").map((link) => {
      const section = link.view === "iso27001-isms" && isSection(link.section) ? link.section : null;
      return (
        <ListRow
          key={`${link.view}:${link.section ?? ""}`}
          title={t(`link_${link.label}`, { defaultValue: link.label })}
          href={clauseLinkHref(clause.clause, link)}
          onActivate={section ? () => onNavigate({ section }) : undefined}
          status={<RowGoEnd count={linkCount(link)} />}
        />
      );
    });
    if (canManageObjectives) {
      for (const kind of REGISTER_CLAUSES[clause.clause] ?? []) rows.push(registerRow(clause.clause, kind, clause.links));
    }
    if (clause.clause === OBJECTIVES_CLAUSE) {
      const id = rowId(clause.clause, OBJECTIVES_VIEW);
      rows.push(
        <ListRow
          key={OBJECTIVES_VIEW}
          titleId={id}
          title={t("informationSecurityObjectives62")}
          href={iso27001Href(viewRoute(OBJECTIVES_VIEW))}
          onActivate={() => open(OBJECTIVES_VIEW, id)}
          status={<RowGoEnd count={objectivesQuery.data?.length === 0 ? t("clauseNoneYet") : objectivesQuery.data?.length} />}
        />,
      );
    }
    return rows;
  }

  return (
    <AsideSections>
      {clauses.map((clause) => {
        const title = t("clause", { clause: clause.clause, title: t(`clause${clause.clause}`, { defaultValue: clause.title }) });
        const rows = clauseRows(clause);
        const pending = clauseMetricFacts(clause.metrics.filter(needsAction));
        const facts = clauseMetricFacts(clause.metrics.filter(metric => !needsAction(metric)));
        return (
          <AsideSection
            key={clause.clause}
            title={title}
            state={clause.readinessState ? (
              <>
                <ReadinessText state={clause.readinessState} />
                {clause.readinessState === "not_met" && (
                  <TextLink
                    href={packHref(ISO27001_PACK_KEY, clause.clause)}
                    label={t("viewRequirementOfClause", { clause: clause.clause })}
                  >
                    {t("viewRequirement")}</TextLink>
                )}
              </>
            ) : undefined}
            facts={pending.length + facts.length > 0 ? (
              <Facts placement="peek" aria-label={t("clauseLiveMetrics", { clause: clause.clause })} items={[
                ...pending.map(({ label, value }) => ({ label, value: <StatusMark form="attention" label={value} /> })),
                ...facts,
              ]} />
            ) : undefined}
          >
            {rows.length > 0 && <Rows kind="links" aria-label={t("clauseRecords", { clause: clause.clause })}>{rows}</Rows>}
          </AsideSection>
        );
      })}
      {canManageObjectives && otherRegisters.length > 0 && (
        <AsideSection title={t("annexARegisters")}>
          <Rows kind="links" aria-label={t("annexARegisters")}>{otherRegisters.map(kind => registerRow("annex", kind, []))}</Rows>
        </AsideSection>
      )}
    </AsideSections>
  );
}
