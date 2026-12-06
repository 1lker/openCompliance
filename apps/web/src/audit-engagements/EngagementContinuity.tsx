import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { reasonText } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import type { CheckContinuity, ContinuityInterval, EngagementContinuity as Continuity } from "./continuityTransport";
import type { PeriodState } from "./types";
import { useEngagementContinuity } from "./useEngagementContinuity";

const COVERAGE: Record<ContinuityInterval["state"], Coverage> = {
  complete: "collected",
  incomplete: "partly_collected",
  not_collected: "not_collected",
  not_connected: "not_connected",
};

function gapText(gaps: number) {
  if (gaps === 0) return "No gaps";
  return gaps === 1 ? "1 gap" : `${gaps} gaps`;
}

function CheckIntervals({ check, position }: { check: CheckContinuity; position: number }) {
  const name = check.repository ?? `an unnamed repository (${position})`;
  return (
    <VStack as="li" gap={1}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text weight="semibold">{name}</Text>
        <Text color="secondary" hasTabularNumbers>{gapText(check.gaps)}</Text>
      </HStack>
      <VStack as="ul" gap={1} aria-label={`Collection of ${name} over the period`}>
        {check.intervals.map((interval) => (
          <HStack as="li" key={interval.from} gap={2} vAlign="center" wrap="wrap">
            <CoverageText
              coverage={COVERAGE[interval.state]}
              detail={interval.reason && reasonText([interval.reason])}
            />
            <Text type="supporting" hasTabularNumbers>
              <DateText value={interval.from} withTime /> to <DateText value={interval.until} withTime />
            </Text>
          </HStack>
        ))}
      </VStack>
    </VStack>
  );
}

/** What the section shows when no repository was in scope: why, and what happens next. */
function NoRepository({ continuity, periodState, canConnect }: {
  continuity: Continuity;
  periodState: PeriodState;
  canConnect: boolean;
}) {
  if (periodState === "not_started") {
    return <EmptyState title="The period has not started" description="Collection is listed here once the period starts." headingLevel={4} />;
  }
  if (!continuity.githubConnected) {
    return (
      <EmptyState
        title="GitHub is not connected"
        description="Once GitHub is connected and repositories are selected, their collection is listed here."
        headingLevel={4}
        actions={canConnect
          ? <Button label={providerDisplay.github.setup.label} variant="secondary" href={providerDisplay.github.setup.href} />
          : undefined}
      />
    );
  }
  return (
    <EmptyState
      title="No GitHub repository in scope"
      description="No GitHub repository was selected for collection during the period."
      headingLevel={4}
    />
  );
}

/**
 * Collection continuity of each GitHub repository in scope over the engagement's period. Every
 * interval is listed in order, so a gap cannot be hidden. Connectors this view does not check
 * are named.
 */
export default function EngagementContinuity({ access, engagementId, periodState, loadedAt, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  periodState: PeriodState;
  loadedAt: string | undefined;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { load, retry } = useEngagementContinuity({ access, engagementId, loadedAt, onAuthFailure });
  const unchecked = load.status === "ready" ? load.continuity.uncheckedConnectors : [];
  return (
    <VStack as="section" aria-labelledby="engagement-continuity-heading" gap={2}>
      <Mark kind="connector" id="github" size="lg">
        <Heading id="engagement-continuity-heading" level={3}>GitHub collection continuity</Heading>
      </Mark>
      <Text as="p" color="secondary">
        When GitHub collected each repository in scope during the period. Every interval without complete collection is a gap.
      </Text>
      {unchecked.length > 0 && (
        <VStack gap={1}>
          <Text as="p" id="engagement-continuity-unchecked" color="secondary">Not checked here:</Text>
          <VStack as="ul" gap={1} aria-labelledby="engagement-continuity-unchecked">
            {unchecked.map((provider) => (
              <li key={provider}>
                <Mark kind="connector" id={provider}>
                  <Text color="secondary">{providerDisplay[provider].label}</Text>
                </Mark>
              </li>
            ))}
          </VStack>
        </VStack>
      )}
      {load.status === "loading" && <Spinner label="Loading collection continuity" />}
      {load.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Collection continuity could not be loaded"
          endContent={<Button label="Retry" onClick={retry} />}
        />
      )}
      {load.status === "ready" && (load.continuity.checks.length === 0
        ? <NoRepository continuity={load.continuity} periodState={periodState} canConnect={access.role === "operator"} />
        : (
          <VStack as="ul" gap={3} aria-label="GitHub repositories">
            {load.continuity.checks.map((check, index) => (
              <CheckIntervals key={check.repositoryId} check={check} position={index + 1} />
            ))}
          </VStack>
        ))}
    </VStack>
  );
}
