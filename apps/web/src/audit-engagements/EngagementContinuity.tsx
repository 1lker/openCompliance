import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import type { CheckContinuity, ContinuityInterval } from "./continuityTransport";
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
        <Text weight="semibold">GitHub changes in {name}</Text>
        <Text color="secondary" hasTabularNumbers>{gapText(check.gaps)}</Text>
      </HStack>
      <VStack as="ul" gap={1} aria-label={`Collection of ${name} over the period`}>
        {check.intervals.map((interval) => (
          <HStack as="li" key={interval.from} gap={2} vAlign="center" wrap="wrap">
            <CoverageText coverage={COVERAGE[interval.state]} detail={interval.reason} />
            <Text type="supporting" hasTabularNumbers>
              <DateText value={interval.from} withTime /> to <DateText value={interval.until} withTime />
            </Text>
          </HStack>
        ))}
      </VStack>
    </VStack>
  );
}

/**
 * Collection continuity of each automated check over the engagement's period. Every interval is
 * listed in order, so a gap cannot be hidden.
 */
export default function EngagementContinuity({ access, engagementId, loadedAt, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  loadedAt: string | undefined;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { load, retry } = useEngagementContinuity({ access, engagementId, loadedAt, onAuthFailure });
  return (
    <VStack as="section" aria-labelledby="engagement-continuity-heading" gap={2}>
      <Heading id="engagement-continuity-heading" level={3}>Collection continuity</Heading>
      <Text as="p" color="secondary">
        When each automated check was collected during the period. Every interval without complete collection is a gap.
      </Text>
      {load.status === "loading" && <Spinner label="Loading collection continuity" />}
      {load.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Collection continuity could not be loaded"
          endContent={<Button label="Load continuity again" onClick={retry} />}
        />
      )}
      {load.status === "ready" && (load.continuity.checks.length === 0
        ? <Text as="p">No automated check collected evidence for this period.</Text>
        : (
          <VStack as="ul" gap={3} aria-label="Automated checks">
            {load.continuity.checks.map((check, index) => (
              <CheckIntervals key={check.repositoryId} check={check} position={index + 1} />
            ))}
          </VStack>
        ))}
    </VStack>
  );
}
