import { useQuery } from "@tanstack/react-query";
import type { CheckStatus, NextAuditMilestone, Overview, WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { myWorkQuery } from "../my-work/queries";
import { groupRecords } from "../my-work/transport";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { RelativeTime } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { HomeSummary, HomeSummaryTile, StackedBar, UrgencyText } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { meets } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { AuditPhases } from "./AuditPhases";
import { checkResults, RESULT_SWATCHES, useNextAudit } from "./HomeCounts";
import { waitingAudit } from "./waitingAudit";

const t = i18n.getFixedT(null, "shell-home");

/** The next audit: the time left, the engagement, its milestone and its phases; the tile opens the engagement. */
function NextAuditTile({ access, milestone }: { access: WorkspaceAccess; milestone: NextAuditMilestone }) {
  const { title, href, audit, countdown, date, progress, flagged } = useNextAudit(access, milestone);
  return (
    <HomeSummaryTile
      label={t("home.nextAudit")}
      value={countdown ? countdown.value : date}
      unit={countdown?.unit}
      href={href}
      details={[
        title,
        countdown && date,
        progress && (
          <>
            {progress}
            {flagged > 0 && <>{" · "}<UrgencyText tone="danger">{t("home.flagged", { value: formatCount(flagged) })}</UrgencyText></>}
          </>
        ),
      ]}
      chart={audit ? <AuditPhases audit={audit} /> : undefined}
    />
  );
}

/**
 * The checks: the count that needs work as the figure (failed checks, else checks with insufficient evidence, else the
 * passed ones), the other results that have any on one line, when the latest check ran, and one bar of the results.
 * The tile opens Evidence filtered to the figure's result and `Open Evidence` opens all of it. Before any check is
 * recorded, the step that records them.
 */
function ChecksTile({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const canOpen = !isRoleRestricted(access, "evidence");
  if (overview.total === 0) {
    return (
      <HomeSummaryTile
        label={t("home.checks")}
        details={[t("states.noChecksRecordedYet")]}
        action={!isRoleRestricted(access, "connectors") && <ActionLink href={workspaceHref("connectors")} label={t("home.setUpAConnector")} />}
      />
    );
  }
  const results = checkResults(overview);
  const lead: CheckStatus = overview.failed > 0 ? "failed" : overview.insufficientEvidence > 0 ? "insufficient_evidence" : "passed";
  const count = results.find(([result]) => result === lead)?.[1] ?? 0;
  const others = results.filter(([result, part]) => result !== lead && part > 0)
    .map(([result, part]) => `${t(`results.${result}`)} ${formatCount(part)}`);
  return (
    <HomeSummaryTile
      label={lead === "failed" ? t("home.failedChecks") : lead === "insufficient_evidence" ? t("shell.insufficientEvidence") : t("home.checks")}
      value={formatCount(count)}
      unit={t("home.ofTotal", { total: formatCount(overview.total) })}
      tone={lead === "failed" ? "danger" : "neutral"}
      href={canOpen ? workspaceHref("evidence", lead === "passed" ? {} : { result: lead }) : undefined}
      details={[
        others.length > 0 && others.join(" · "),
        overview.passed === overview.total && t("home.everyCheckPasses"),
        overview.latestCheckedAt && <>{t("home.checked")} <RelativeTime value={overview.latestCheckedAt} isCompact /></>,
      ]}
      chart={<StackedBar parts={results.map(([result, part]) => ({ key: result, count: part, swatch: RESULT_SWATCHES[result] }))} />}
      action={canOpen && <ActionLink href={workspaceHref("evidence")} label={t("home.openEvidence")} />}
    />
  );
}

/**
 * Home's summary band (DESIGN.md pattern 4): the next audit, the late work, the failed checks and the open audit
 * requests, each a count with its noun and the link to the records counted. It observes the queue's read and the
 * overview and reads only the audit's request list itself; a figure whose read has not answered, or that the member
 * may not see, is left out.
 */
export default function HomeSummaryBand({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const program = meets(access, "program_management:workspace");
  const scope = program ? "everyone" : "mine";
  const work = useQuery({ ...myWorkQuery(access, scope), enabled: false });
  // The open request list of one audit; optional, so its failure only leaves the tile out.
  const requests = useQuery({
    queryKey: ["home-waiting-audit", ...sessionScopeKey(access)],
    enabled: program && work.isSuccess,
    queryFn: ({ signal }) => waitingAudit(access, withRequestTimeout(signal)),
  });
  const milestone = overview?.nextAuditMilestone ?? undefined;
  const overdue = work.data ? groupRecords(work.data.groups.overdue) : undefined;
  const dueToday = work.data ? groupRecords(work.data.groups.dueToday) : 0;
  const waiting = program && work.isSuccess && !requests.isError ? requests.data : null;
  return (
    <HomeSummary label={t("home.summary")}>
      {milestone && <NextAuditTile access={access} milestone={milestone} />}
      {overdue !== undefined && (
        <HomeSummaryTile
          label={t("home.overdue")}
          value={overdue > 0 ? formatCount(overdue) : undefined}
          tone="danger"
          href={workspaceHref("my-work", { ...(program ? { scope } : {}), urgency: "overdue" })}
          details={[
            overdue === 0 && t("home.nothingOverdue"),
            dueToday > 0 && t("home.dueTodayCount", { value: formatCount(dueToday) }),
          ]}
        />
      )}
      {overview && <ChecksTile access={access} overview={overview} />}
      {waiting && (
        <HomeSummaryTile
          label={t("home.auditRequests")}
          value={formatCount(waiting.waiting)}
          unit={t("home.waitingUnit")}
          href={workspaceHref("engagements", { engagement: waiting.id, section: "requests" })}
          details={[
            waiting.title,
            waiting.overdue > 0 && <UrgencyText tone="danger">{t("home.late", { total: formatCount(waiting.overdue) })}</UrgencyText>,
          ]}
        />
      )}
    </HomeSummary>
  );
}
