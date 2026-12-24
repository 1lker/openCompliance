import { i18n } from "./i18n";
import { testTitle } from "./i18n/testTitles";
import { formatCount } from "./ui/format";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { CheckStatus, Overview, WorkspaceAccess } from "./api";
import { checkSubjectText } from "./evidence/CheckSourceFacts";
import { evidenceHref } from "./overview-workflow/workflowState";
import { workspaceHref } from "./routes/paths";
import { DateText } from "./ui/DateText";
import { DividerRows, InlineFacts, ItemLines, MachineText, Region, RowWithAction, StatTile, TileGrid } from "./ui/layout";
import { CheckResultBadge } from "./ui/status/CheckResultBadge";
import { isRoleRestricted } from "./workspace-session/selectors";
import "./ui/icons";
import { ActionLink } from "./ui/layout/ActionLink";

const t = i18n.getFixedT(null, "shell-home");

export { evidenceHref };

export function CalendarDate({ value }: { value: string }) {
  return <DateText value={value} />;
}

/**
 * A recorded moment in the product's one format, to the minute and always in
 * UTC: "4 Dec 2026, 06:00 UTC". The full recorded value stays in the `<time>`
 * element's `dateTime`.
 */
export function CheckTimestamp({ value }: { value: string }) {
  return <DateText value={value} withTime />;
}

function CountText({ count, total }: { count: number; total: number }) {
  return <Text hasTabularNumbers>{t("home.checksCount", { count: total, part: formatCount(count), total: formatCount(total) })}</Text>;
}

type ResultCount = { result: CheckStatus; count: number };

/** Check results render through `CheckResultBadge` while their count is above zero; zero counts stay plain words. */
function ResultLabel({ result, count }: ResultCount) {
  if (count > 0) return <CheckResultBadge result={result} />;
  return <Text color="secondary">{resultWords[result]}</Text>;
}

const resultWords: Record<CheckStatus, string> = {
  get failed() { return t("shell.failed"); },
  get insufficient_evidence() { return t("shell.insufficientEvidence"); },
  get passed() { return t("shell.passed"); },
  get not_applicable() { return t("shell.notApplicable"); },
};

/** Check results as stat tiles, each with the total it is part of; the whole tile opens the Evidence list filtered to that result. */
export function CheckCounts({ access, overview }: { access?: WorkspaceAccess | null; overview: Overview }) {
  const { total, failed, insufficientEvidence, passed } = overview;
  const notApplicable = Math.max(0, total - failed - insufficientEvidence - passed);
  const counts: ResultCount[] = [
    { result: "failed", count: failed },
    { result: "insufficient_evidence", count: insufficientEvidence },
    { result: "passed", count: passed },
    ...(notApplicable > 0 ? [{ result: "not_applicable" as const, count: notApplicable }] : []),
  ];
  const canOpenEvidence = !access || !isRoleRestricted(access, "evidence");
  return (
    <TileGrid maxColumns={counts.length === 3 ? 3 : 4} aria-label={t("shell.checkResults")}>
      {counts.map(({ result, count }) => {
        const label = <ResultLabel result={result} count={count} />;
        const value = <CountText count={count} total={total} />;
        return canOpenEvidence ? (
          <StatTile
            key={result}
            label={label}
            value={value}
            href={workspaceHref("evidence", { result, runs: "latest" })}
            linkLabel={t("home.result", { label: resultWords[result], count: total, value: formatCount(total), part: formatCount(count) })}
          />
        ) : (
          <StatTile key={result} label={label} value={value} />
        );
      })}
    </TileGrid>
  );
}

export default function WorkspaceOverview({ overview }: { overview: Overview }) {
  const { latestCheckedAt } = overview;

  return (
    <>
      <Region
        title={t("shell.checkResults")}
        headingId="check-results-heading"
        meta={latestCheckedAt && <>{t("shell.latestObservation")} <CheckTimestamp value={latestCheckedAt} /></>}
      >
        <CheckCounts access={overview.access} overview={overview} />
      </Region>

      <RecentChecks overview={overview} />
    </>
  );
}

/** The latest checks, newest first, each linked to its record on Evidence. */
export function RecentChecks({ overview }: { overview: Overview }) {
  const { t: controls } = useTranslation("controls-frameworks");
  const { total, recentChecks } = overview;
  return (
    <Region
      title={t("shell.recentChecks")}
      headingId="recent-checks-heading"
      meta={t("home.share", { done: formatCount(recentChecks.length), total: formatCount(total) })}
      actions={<ActionLink href={workspaceHref("evidence")} label={t("shell.viewAllChecks")} />}
    >
      <DividerRows as="ul" kind="log">
        {recentChecks.map((check) => {
          const subject = !check.selfReported && check.provider === "github"
            ? <MachineText type="supporting" color="secondary"><bdi>{checkSubjectText(check)}</bdi></MachineText>
            : <Text type="supporting" color="secondary"><bdi>{checkSubjectText(check)}</bdi></Text>;
          return (
            <RowWithAction
              key={check.id}
              summary={(
                <ItemLines
                  lead={(
                    <Link
                      href={evidenceHref(check.id)}
                      label={check.selfReported
                        ? `${testTitle(check.title)} ${check.repository} ${controls("selfReported")}`
                        : `${testTitle(check.title)} ${check.repository}`}
                    >
                      {testTitle(check.title)}
                    </Link>
                  )}
                  supporting={(
                    <InlineFacts
                      items={[
                        subject,
                        <Text key="time" type="supporting" color="secondary" hasTabularNumbers>
                          <CheckTimestamp value={check.checkedAt} />
                        </Text>,
                      ]}
                    />
                  )}
                />
              )}
              action={<CheckResultBadge result={check.status} />}
            />
          );
        })}
      </DividerRows>
    </Region>
  );
}
