import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { reasonText } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { ContentStack, DividerRows, InlineRow, PageFailure, TightStack } from "../ui/layout";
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
  if (gaps === 0) return "No gaps";
  return gaps === 1 ? "1 gap" : `${gaps} gaps`;
}

function CheckIntervals({ check, position }: { check: CheckContinuity; position: number }) {
  const name = check.repository ?? `an unnamed repository (${position})`;
  return (
    <TightStack>
      <InlineRow>
        <Text weight="semibold">{name}</Text>
        <Text type="supporting" color="secondary" hasTabularNumbers>{gapText(check.gaps)}</Text>
      </InlineRow>
      <DividerRows kind="log" aria-label={`Collection of ${name} over the period`}>
        {check.intervals.map((interval) => (
          <InlineRow key={interval.from}>
            <IntervalStatus interval={interval} />
            <Text type="supporting" color="secondary" hasTabularNumbers>
              <DateText value={interval.from} withTime /> to <DateText value={interval.until} withTime />
            </Text>
          </InlineRow>
        ))}
      </DividerRows>
    </TightStack>
  );
}

/** What the section shows when no repository was in scope: why, and what happens next. */
function NoRepository({ continuity, periodState, canConnect }: {
  continuity: Continuity;
  periodState: PeriodState;
  canConnect: boolean;
}) {
  if (periodState === "not_started") {
    return <EmptyState isCompact title="The period has not started" description="Collection is listed here once the period starts." headingLevel={3} />;
  }
  if (!continuity.githubConnected) {
    const githubSetup = providerDisplay.github.setup;
    return (
      <EmptyState
        isCompact
        title="GitHub is not connected"
        description="Once GitHub is connected and repositories are selected, their collection is listed here."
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
      title="No GitHub repository in scope"
      description="No GitHub repository was selected for collection during the period."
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
      title="GitHub collection continuity"
      headingId="engagement-continuity-heading"
      level={2}
      mark={{ kind: "connector", id: "github" }}
      description="When GitHub collected each repository in scope during the period. Every interval without complete collection is a gap."
    >
      <ContentStack>
        {unchecked.length > 0 && (
          <TightStack>
            <Text as="p" id="engagement-continuity-unchecked" type="supporting" color="secondary">Not checked here:</Text>
            <DividerRows kind="log" aria-labelledby="engagement-continuity-unchecked">
              {unchecked.map((provider) => (
                <Mark key={provider} kind="connector" id={provider}>
                  <Text color="secondary">{providerDisplay[provider].label}</Text>
                </Mark>
              ))}
            </DividerRows>
          </TightStack>
        )}
        {load.status === "loading" && <RegionSkeleton label="Loading collection continuity" rows={3} />}
        {load.status === "error" && (
          <PageFailure
            kind="load"
            title="Collection continuity could not be loaded"
            onRetry={retry}
          />
        )}
        {load.status === "ready" && (load.continuity.checks.length === 0
          ? <NoRepository continuity={load.continuity} periodState={periodState} canConnect={access.role === "operator"} />
          : (
            <DividerRows aria-label="GitHub repositories">
              {load.continuity.checks.map((check, index) => (
                <CheckIntervals key={check.repositoryId} check={check} position={index + 1} />
              ))}
            </DividerRows>
          ))}
      </ContentStack>
    </Region>
  );
}
