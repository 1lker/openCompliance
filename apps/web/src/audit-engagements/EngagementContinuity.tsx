import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { reasonText } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { ContentStack, DividerRows, InlineRow, PageFailure, TightStack, TokenList } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import type { CheckContinuity, ContinuityInterval, EngagementContinuity as Continuity } from "./continuityTransport";
import type { PeriodState } from "./types";
import { useEngagementContinuity } from "./useEngagementContinuity";

const COVERAGE: Record<Exclude<ContinuityInterval["state"], "not_connected">, Coverage> = {
  complete: "collected",
  incomplete: "partly_collected",
  not_collected: "not_collected",
};

function IntervalStatus({ interval }: { interval: ContinuityInterval }) {
  const detail = interval.reason ? reasonText([interval.reason]) : undefined;
  if (interval.state === "not_connected") {
    return <ConnectorHealthText state="not_configured" reason={detail} />;
  }
  return <CoverageText coverage={COVERAGE[interval.state]} detail={detail} />;
}

function gapText(gaps: number) {
  if (gaps === 0) return translate("noGaps");
  return translate("counts.gap", { count: gaps, value: inlineCount(gaps) });
}

function CheckIntervals({ check, position }: { check: CheckContinuity; position: number }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const name = check.repository ?? auditT("anUnnamedRepositoryPosition", { position: inlineCount(position) });
  return (
    <TightStack>
      <InlineRow>
        <Text weight="semibold">{name}</Text>
        <Text type="supporting" color="secondary" hasTabularNumbers>{gapText(check.gaps)}</Text>
      </InlineRow>
      <DividerRows kind="log" aria-label={auditT("collectionOfNameOverThePeriod", { name })}>
        {check.intervals.map((interval) => (
          <InlineRow key={interval.from}>
            <IntervalStatus interval={interval} />
            <Text type="supporting" color="secondary" hasTabularNumbers>
              <DateText value={interval.from} withTime /> {auditT("to")} <DateText value={interval.until} withTime />
            </Text>
          </InlineRow>
        ))}
      </DividerRows>
    </TightStack>
  );
}

/** What the section shows when no repository was in scope: why, and what happens next. */
function NoRepository({ continuity, periodState, access }: {
  continuity: Continuity;
  periodState: PeriodState;
  access: WorkspaceAccess;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  if (periodState === "not_started") {
    return <EmptyState isCompact title={auditT("thePeriodHasNotStarted")} description={auditT("collectionIsListedHereOnceThePeriodStarts")} headingLevel={3} />;
  }
  if (!continuity.githubConnected) {
    const githubSetup = providerDisplay.github.setup;
    const canConnect = canOpenProviderSetup(access, "github");
    return (
      <EmptyState
        isCompact
        title={auditT("githubIsNotConnected")}
        description={auditT(access.role === "operator" && !canConnect
          ? "askAnAdministratorToConnectGitHub"
          : "onceGitHubIsConnectedAndRepositoriesAreSelectedTheir")}
        headingLevel={3}
        actions={canConnect && githubSetup.href !== null
          ? <Button label={githubSetup.label} variant="secondary" href={githubSetup.href} />
          : undefined}
      />
    );
  }
  return (
    <EmptyState
      isCompact
      title={auditT("noGitHubRepositoryInScope")}
      description={auditT("noGitHubRepositoryWasSelectedForCollectionDuringThe")}
      headingLevel={3}
    />
  );
}

/**
 * Collection continuity of each GitHub repository in scope over the engagement's period. Every
 * interval is listed in order, so a gap cannot be hidden. Connectors this view does not check
 * are named.
 */
export default function EngagementContinuity({
  access,
  engagementId,
  periodState,
  loadedAt,
  onContinuityStatus,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  periodState: PeriodState;
  loadedAt: string | undefined;
  onContinuityStatus?: (status: { githubConnected: boolean; hasContent: boolean }) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { load, retry } = useEngagementContinuity({ access, engagementId, loadedAt, onAuthFailure });
  const ready = load.status === "ready" ? load.continuity : undefined;
  const hasContent = ready
    ? (ready.githubConnected || ready.checks.length > 0 || ready.uncheckedConnectors.length > 0)
    : true;
  useEffect(() => {
    if (!ready || !onContinuityStatus) return;
    onContinuityStatus({ githubConnected: ready.githubConnected, hasContent });
  }, [hasContent, onContinuityStatus, ready]);

  if (ready && !hasContent) return null;
  const unchecked = ready ? ready.uncheckedConnectors : [];
  return (
    <Region
      title={auditT("githubCollectionContinuity")}
      headingId="engagement-continuity-heading"
      level={2}
      mark={{ kind: "connector", id: "github" }}
      description={auditT("whenGitHubCollectedEachRepositoryInScopeDuringThe")}
    >
      <ContentStack>
        {load.status === "loading" && <RegionSkeleton label={auditT("loadingCollectionContinuity")} rows={3} />}
        {load.status === "error" && (
          <PageFailure
            kind="load"
            title={auditT("collectionContinuityCouldNotBeLoaded")}
            onRetry={retry}
          />
        )}
        {load.status === "ready" && (load.continuity.checks.length === 0
          ? <NoRepository continuity={load.continuity} periodState={periodState} access={access} />
          : (
            <DividerRows aria-label={auditT("githubRepositories")}>
              {load.continuity.checks.map((check, index) => (
                <CheckIntervals key={check.repositoryId} check={check} position={index + 1} />
              ))}
            </DividerRows>
          ))}
        {unchecked.length > 0 && (
          <TightStack>
            <Text as="p" type="supporting" color="secondary">{auditT("notCheckedHere")}</Text>
            {/* Every name stays in view, but side by side: one per line, they push the rest of the page out of reach. */}
            <TokenList isSpaced aria-label={auditT("notCheckedHere")}>
              {unchecked.map((provider) => (
                <Mark key={provider} kind="connector" id={provider}>
                  <Text type="supporting" color="secondary">{providerDisplay[provider].label}</Text>
                </Mark>
              ))}
            </TokenList>
          </TightStack>
        )}
      </ContentStack>
    </Region>
  );
}
