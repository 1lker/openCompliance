import { useQuery } from "@tanstack/react-query";
import type { NextAuditMilestone, Overview, WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { myWorkQuery } from "../my-work/queries";
import { groupRecords } from "../my-work/transport";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { RelativeTime } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { HomeSummary, HomeSummaryTile, StackedBar, UrgencyText } from "../ui/layout";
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
    enabled: program,
    queryFn: ({ signal }) => waitingAudit(access, withRequestTimeout(signal)),
  });
  const milestone = overview?.nextAuditMilestone ?? undefined;
  const overdue = work.data ? groupRecords(work.data.groups.overdue) : undefined;
  const dueToday = work.data ? groupRecords(work.data.groups.dueToday) : 0;
  const waiting = program && !requests.isError ? requests.data : null;
  const results = overview && overview.total > 0 ? checkResults(overview) : undefined;
  const canOpenEvidence = !isRoleRestricted(access, "evidence");
  return (
    <HomeSummary label={t("home.summary")}>
      {milestone && <NextAuditTile access={access} milestone={milestone} />}
      <HomeSummaryTile
        label={t("home.overdue")}
        value={overdue ? formatCount(overdue) : undefined}
        tone="danger"
        href={workspaceHref("my-work", { ...(program ? { scope } : {}), urgency: "overdue" })}
        details={[
          overdue === 0 && t("home.nothingOverdue"),
          dueToday > 0 && t("home.dueTodayCount", { value: formatCount(dueToday) }),
        ]}
      />
      {overview && results && (
        <HomeSummaryTile
          label={t("home.failedChecks")}
          value={formatCount(overview.failed)}
          unit={t("home.ofTotal", { total: formatCount(overview.total) })}
          tone={overview.failed > 0 ? "danger" : "neutral"}
          href={canOpenEvidence ? workspaceHref("evidence", { result: "failed" }) : undefined}
          details={[
            t("home.otherResults", { insufficient: formatCount(overview.insufficientEvidence), passed: formatCount(overview.passed) }),
            overview.latestCheckedAt && <>{t("home.checked")} <RelativeTime value={overview.latestCheckedAt} isCompact /></>,
          ]}
          chart={<StackedBar parts={results.map(([result, count]) => ({ key: result, count, swatch: RESULT_SWATCHES[result] }))} />}
        />
      )}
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
