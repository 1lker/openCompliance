import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { ApiError, type CheckStatus, type NextAuditMilestone, type Overview, type WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { listAuditEngagements } from "../audit-engagements/transport";
import { evidenceCounts } from "../framework-packs/evidenceProgress";
import { translate } from "../i18n/controlsFrameworks";
import { entryName, entryPack, entryReadiness, frameworkEntries, isEntryActive, type FrameworkEntry } from "../framework-packs/frameworkFamilies";
import { packHref } from "../framework-packs/pack-display";
import { packsQuery, readinessQuery } from "../framework-packs/queries";
import { packKey, type FrameworkReadiness, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { myWorkQuery } from "../my-work/queries";
import { workspaceHref } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { RelativeTime } from "../ui/DateText";
import { SegmentedBar } from "../ui/SegmentedBar";
import {
  EmptyState, HomeCard, HomeNote, MeterLine, MeterList, StackedBar, StatLines, TightStack,
  type HomeSwatch,
} from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";
import { Mark } from "../ui/marks/Mark";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { milestoneDate } from "./homeDescription";
import { HOME_PREVIEW_LIMIT, LoadedAt, useHomeRead } from "./homeReads";
import { PeopleShares, usePeopleShares } from "./PeopleShares";

const t = i18n.getFixedT(null, "shell-home");

function frameworkRowsKey(access: WorkspaceAccess) {
  return `open-compliance.home-framework-rows:${sessionScopeKey(access).join("|")}`;
}

/** How many active frameworks this member's Coverage listed on this device the last time, at most the preview limit. A damaged value is ignored. */
function rememberedFrameworkRows(access: WorkspaceAccess): number | undefined {
  try {
    const raw = window.localStorage.getItem(frameworkRowsKey(access));
    if (raw === null || !/^\d+$/.test(raw)) return undefined;
    return Math.min(HOME_PREVIEW_LIMIT, Number(raw));
  } catch {
    return undefined;
  }
}

function rememberFrameworkRows(access: WorkspaceAccess, count: number) {
  try {
    window.localStorage.setItem(frameworkRowsKey(access), String(count));
  } catch {
    // Without storage, Home keeps the one-row loading skeleton.
  }
}

/**
 * The placeholder while the packs load: as many framework rows as this device last saw, and one the first time or where
 * it saw the one-line empty state, as the queue and Recent activity reserve.
 */
function FrameworkRowsSkeleton({ access }: { access: WorkspaceAccess }) {
  const label = t("home.loadingActiveFrameworks");
  const remembered = rememberedFrameworkRows(access);
  return <RegionSkeleton label={label} rows={remembered || 1} />;
}

/**
 * No check is recorded yet: checks come from a connected source, so setting one up is the next step. Connectors lists
 * every source, not only GitHub, which a server may not offer.
 */
function NoChecks({ access }: { access: WorkspaceAccess }) {
  return (
    <EmptyState variant="first-use" placement="region">
      {t("states.noChecksRecordedYet")}{!isRoleRestricted(access, "connectors") && <> <TextLink href={workspaceHref("connectors")}>{t("home.setUpAConnector")}</TextLink></>}
    </EmptyState>
  );
}

/** A gap can cite several requirements, and several gaps can cite the same requirement. */
function leadingGap(pack: PackSummary, detail?: FrameworkReadiness) {
  const unmapped = pack.requirementCount - pack.mappedRequirementCount;
  let count = unmapped;
  let reason = t("home.aMappedControl");
  if (detail && detail.figure.met === pack.readiness?.met && detail.figure.applicable === pack.readiness.applicable) {
    const unmet = new Set(detail.requirements.map((row) => row.identifier));
    for (const [part, need] of [
      [detail.policies, t("home.aPolicyInForce")],
      [detail.evidenceDocuments, t("home.evidenceDocuments")],
      [detail.controls, t("home.currentControlEvidence")],
      [detail.checks, t("home.passingChecks")],
    ] as const) {
      const affected = new Set(part.missing.flatMap((gap) => gap.requirements).filter((id) => unmet.has(id)));
      if (affected.size > count) {
        count = affected.size;
        reason = need;
      }
    }
  }
  if (count <= 0) return t("home.viewUnmetRequirements");
  return t("home.need", { count: count, value: formatCount(count), reason });
}

/**
 * One active framework in the Frameworks card, as the Frameworks page lists it (SOC 2 once, over its active
 * categories): its mark and name (the link to the framework) with the percentage at the end, its readiness bar, and the
 * count the percentage stands for; at 0% what most of its unmet requirements lack.
 */
function FrameworkLine({ access, entry, pack }: { access: WorkspaceAccess; entry: FrameworkEntry; pack: PackSummary }) {
  const figure = entryReadiness(entry);
  const label = entryName(entry);
  const explain = figure?.percent === 0 && figure.notMet > 0;
  const detail = useQuery({
    ...readinessQuery(access, pack, null),
    enabled: explain && pack.mappedRequirementCount > 0,
  });
  const name = <Mark kind="framework" id={pack.framework}><Text>{label}</Text></Mark>;
  const hasPercent = Boolean(figure && figure.percent !== null && figure.percent !== undefined);
  const gap = hasPercent && explain ? leadingGap(pack, detail.isError ? undefined : detail.data?.readiness) : undefined;
  const values = figure && hasPercent ? {
    percent: formatCount(figure.percent!),
    met: formatCount(figure.met),
    total: formatCount(figure.applicable),
    due: formatCount(figure.dueSoon),
  } : undefined;
  const words = figure && values
    ? t(figure.dueSoon > 0 ? "home.readyDue" : "home.ready", values)
    : t("home.noRequirementApplies");
  const count = figure && hasPercent
    ? t("home.met", { count: figure.applicable, value: formatCount(figure.applicable), met: formatCount(figure.met) })
    : words;
  // Shared controls can count in several categories. Keep each report's counts together.
  const categories = entry.kind === "family" && entry.active.length > 1 ? entry.active : [{ pack, label: undefined }];
  return (
    <MeterLine
      name={isRoleRestricted(access, "frameworks") ? name : (
        <Link
          color="inherit"
          href={hasPercent ? packHref(pack, undefined, gap ? "requirements" : undefined) : workspaceHref("frameworks", { pack: packKey(pack) })}
          label={t(gap ? "home.readinessGap" : "home.readinessLabel", { label, words, gap })}
        >
          {name}
        </Link>
      )}
      // No percentage at the end: the bar draws the share and the line under it gives the count.
      bar={figure && values
        ? (
          <SegmentedBar
            total={Math.max(figure.applicable, 1)}
            tone="muted"
            hasLegend={false}
            valueLabel={t("home.short", values)}
            segments={[
              { label: "met", count: figure.met - figure.dueSoon, variant: "success" },
              { label: "due", count: figure.dueSoon, variant: "warning" },
              { label: "not-met", count: figure.notMet, variant: "error" },
            ]}
          />
        )
        : undefined}
      detail={gap ? t("home.gap", { countText: count, gap }) : count}
    >
      {categories.map((category) => {
        const progress = category.pack?.evidenceProgress;
        if (!progress) return null;
        const title = translate("evidenceCollected");
        const heading = category.label ? `${category.label} · ${title}` : title;
        return (
          <TightStack key={category.label ?? entry.key}>
            <Text type="supporting" weight="medium">{heading}</Text>
            <StatLines label={heading} items={evidenceCounts(progress)} />
          </TightStack>
        );
      })}
    </MeterLine>
  );
}

/** Compare UTC calendar days, including the last day of an audit period in its displayed range. */
export function milestoneCountdown(milestone: NextAuditMilestone, asOf: string) {
  const day = milestone.kind === "period_ends" ? dayBefore(milestone.date) : milestone.date;
  const today = new Date(asOf).toISOString().slice(0, 10);
  const days = (Date.parse(day) - Date.parse(today)) / 86_400_000;
  if (!Number.isFinite(days) || days < 0) return null;
  if (days === 0) return { value: t("home.today"), unit: undefined };
  const ends = milestone.kind === "period_ends" || milestone.kind === "access_ends" || milestone.kind === "phase_ends";
  return { value: formatCount(days), unit: t(ends ? "home.left" : "home.toGo", { count: days }) };
}

/**
 * What Home says about the next audit: the time left (from the queue's UTC day, never the device clock), the
 * engagement (opened only by a member who can), its milestone and, when the register summary has them, the review
 * counts with the flagged items.
 */
export function useNextAudit(access: WorkspaceAccess, milestone: NextAuditMilestone) {
  const title = milestone.engagementTitle.trim();
  const canOpen = !isRoleRestricted(access, "engagements");
  // Observe the queue already fetched by HomeQueue, in its scope. Never start a second read or use the device clock.
  const scope = meets(access, "program_management:workspace") ? "everyone" : "mine";
  const queue = useQuery({ ...myWorkQuery(access, scope), enabled: false, select: (work) => work.asOf });
  // Read only register summaries. An engagement's pinned evidence does not belong on Home.
  const summary = useQuery({
    queryKey: [...auditEngagementKeys.all(access), "home", milestone.engagementId, title],
    enabled: canOpen,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      let after: string | undefined;
      do {
        const page = await listAuditEngagements(after, withRequestTimeout(signal), { q: title });
        if (!sameMemberScope(access, page.access)) return null;
        const match = page.engagements.find((row) => row.id === milestone.engagementId && row.workspaceId === access.workspaceId);
        if (match) return match;
        after = page.nextAfter ?? undefined;
      } while (after);
      return null;
    },
  });
  const audit = canOpen && !summary.isError ? summary.data ?? null : null;
  const countdown = queue.isSuccess ? milestoneCountdown(milestone, queue.data) : null;
  const reviewed = audit && (audit.reviewedItems ?? Math.max(0, audit.reviewItems - audit.itemsToReview));
  const progress = audit && reviewed != null
    ? audit.reviewItems === 0 ? t("home.noReviewItems") : t("home.reviewed", { done: formatCount(reviewed), total: formatCount(reviewed + audit.itemsToReview) })
    : null;
  return {
    title,
    href: canOpen ? workspaceHref("engagements", { engagement: milestone.engagementId }) : undefined,
    audit,
    countdown,
    date: milestoneDate(milestone),
    progress,
    flagged: audit?.flaggedItems ?? 0,
  };
}

export function checkResults(overview: Overview): [CheckStatus, number][] {
  const { total, passed, failed, insufficientEvidence } = overview;
  const notApplicable = Math.max(0, total - failed - insufficientEvidence - passed);
  const results: [CheckStatus, number][] = [
    ["failed", failed],
    ["insufficient_evidence", insufficientEvidence],
    ["passed", passed],
  ];
  if (notApplicable > 0) results.push(["not_applicable", notApplicable]);
  return results;
}

/** Each result's part of the chart and its swatch, in the result palette of the check badges. */
export const RESULT_SWATCHES: Record<CheckStatus, HomeSwatch> = {
  failed: "failed",
  insufficient_evidence: "insufficient",
  passed: "passed",
  not_applicable: "neutral",
};

/**
 * The checks as one bar of their results, and under it a line per result as its legend: its swatch, its name and its
 * count. Each line opens Evidence filtered to that result for a member who can open Evidence.
 */
function ChecksBlock({ access, overview }: { access: WorkspaceAccess; overview: Overview }) {
  const { total, passed } = overview;
  const results = checkResults(overview);
  const canOpen = !isRoleRestricted(access, "evidence");
  return (
    <>
      <StackedBar parts={results.map(([result, count]) => ({ key: result, count, swatch: RESULT_SWATCHES[result] }))} />
      <StatLines
        label={t("shell.checkResults")}
        items={results.map(([result, count]) => {
          const label = t(`results.${result}`);
          return {
            key: result,
            label,
            count,
            swatch: RESULT_SWATCHES[result],
            href: canOpen ? workspaceHref("evidence", { result, runs: "latest" }) : undefined,
            linkLabel: t("home.result", { count: total, value: formatCount(total), label, part: formatCount(count) }),
          };
        })}
      />
      {passed === total && <HomeNote>{t("home.everyCheckPasses")}</HomeNote>}
    </>
  );
}

/**
 * The framework counts' read. Only a refused session asks the workspace to check it again; a scope that offers no
 * packs, or an answer that is not a list of packs, takes these counts away and leaves the rest of Home alone. A
 * member whose capabilities do not reach the packs never reads them, so the refusal cannot end their session.
 */
function useFrameworkCounts(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const packs = useQuery({
    ...packsQuery(access),
    enabled: access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts"),
  });
  const refused = packs.error instanceof ApiError && (packs.error.status === 401 || packs.error.status === 403)
    ? packs.error
    : undefined;
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);
  const withdrawn = Boolean(packs.error && isScopeFailure(packs.error));
  const active = packs.data?.filter((pack) => pack.active) ?? [];
  const failed = packs.isError && !withdrawn;
  const { refetch } = packs;
  const retry = useCallback(() => void refetch(), [refetch]);
  const loaded = Boolean(packs.data);
  const activeCount = frameworkEntries(active).filter(isEntryActive).length;
  useEffect(() => {
    if (loaded) rememberFrameworkRows(access, activeCount);
  }, [access, loaded, activeCount]);
  useHomeRead("counts", { failed, hasResult: loaded, retry });
  return { active, failed, withdrawn, loaded, loadedAt: packs.dataUpdatedAt ? new Date(packs.dataUpdatedAt).toISOString() : undefined };
}

/**
 * The Checks card: a bar of the results with a line per result, and how long ago the latest check ran. Before any
 * check is recorded, the step that records them.
 */
export function HomeChecks({ access, overview }: { access: WorkspaceAccess; overview: Overview | undefined }) {
  const hasChecks = Boolean(overview && overview.total > 0);
  return (
    <HomeCard
      title={t("home.checks")}
      level={3}
      meta={overview?.latestCheckedAt && <>{t("home.checked")} <RelativeTime value={overview.latestCheckedAt} isCompact /></>}
      footer={hasChecks && !isRoleRestricted(access, "evidence") && <ActionLink href={workspaceHref("evidence")} label={t("home.openEvidence")} />}
    >
      {overview && hasChecks ? <ChecksBlock access={access} overview={overview} /> : <NoChecks access={access} />}
    </HomeCard>
  );
}

/**
 * The Frameworks card: each active framework's readiness, a percentage only beside its count, never a score over all
 * of them, then under the name `People` the policy acknowledgements and training completion, each a count of the
 * assigned ones done. The people figures are a card of their own where this card is left out: where the member's
 * scope offers no packs, or none is active and the member cannot activate one.
 */
export function HomeFrameworks({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { active, failed, withdrawn, loaded, loadedAt } = useFrameworkCounts(access, onAccessChange);
  const canActivate = !isRoleRestricted(access, "frameworks");
  const showsFrameworks = access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts") && !withdrawn
    && !(loaded && active.length === 0 && !canActivate);
  const shares = usePeopleShares(access);
  if (!showsFrameworks) return <PeopleShares shares={shares} isAlone />;
  return (
    <HomeCard
      title={t("nav.frameworks")}
      level={3}
      meta={failed && loaded && loadedAt && <LoadedAt label={t("home.frameworkCountsLoaded")} value={loadedAt} />}
      actions={canActivate && loaded && active.length > 0 && <ActionLink href={views.frameworks.href} label={t("home.viewAll")} />}
    >
      {!loaded && (
        failed ? <Text color="secondary">{t("home.frameworkCountsNotAvailable")}</Text> : <FrameworkRowsSkeleton access={access} />
      )}
      {loaded && active.length === 0 && (
        <EmptyState variant="first-use" placement="region">
          {t("states.noActiveFramework")} <TextLink href={views.frameworks.href}>{t("setup.activateAFramework")}</TextLink>
        </EmptyState>
      )}
      {loaded && active.length > 0 && (
        <MeterList label={t("home.readiness")}>
          {frameworkEntries(active).filter(isEntryActive).map((entry) => {
            const pack = entryPack(entry);
            return pack && <FrameworkLine key={entry.key} access={access} entry={entry} pack={pack} />;
          })}
        </MeterList>
      )}
      <PeopleShares shares={shares} />
    </HomeCard>
  );
}
