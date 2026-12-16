import { Grid, GridSpan } from "@astryxdesign/core/Grid";
import { HStack } from "@astryxdesign/core/HStack";
import { ProgressBar, type ProgressBarVariant } from "@astryxdesign/core/ProgressBar";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";

export type BarSegment = {
  /** What the segment counts, as its legend entry says it. */
  label: string;
  count: number;
  variant: Extract<ProgressBarVariant, "accent" | "success" | "warning" | "error" | "neutral">;
};

/**
 * One bar split into the parts of a total, with a legend under it that gives every part's count as
 * text ("2 of 33"), also a part of zero, which the bar cannot draw. The bar is a picture of the
 * legend and is hidden from assistive technology; the legend is the content. The parts are Astryx
 * `ProgressBar` fills on a grid of `total` equal tracks, so a part's width is its share. Where the
 * parts are already listed beside the bar with their counts (Home's check results, each a link),
 * `hasLegend={false}` draws the bar alone.
 */
export function SegmentedBar({ total, segments, hasLegend = true }: {
  total: number;
  segments: readonly BarSegment[];
  hasLegend?: boolean;
}) {
  const drawn = segments.filter((segment) => segment.count > 0);
  return (
    <VStack gap={1}>
      {total > 0 && drawn.length > 0 && (
        <Grid columns={total} gap={0} aria-hidden>
          {drawn.map((segment) => (
            <GridSpan key={segment.label} columns={segment.count}>
              <ProgressBar label={segment.label} isLabelHidden value={1} max={1} variant={segment.variant} className="oc-segment-fill" />
            </GridSpan>
          ))}
        </Grid>
      )}
      {hasLegend && (
        <HStack gap={3} wrap="wrap">
          {segments.map((segment) => (
            <HStack key={segment.label} gap={1} align="center">
              <span className="oc-segment-key" aria-hidden>
                <ProgressBar label={segment.label} isLabelHidden value={1} max={1} variant={segment.variant} className="oc-segment-fill" />
              </span>
              <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                {segment.label}: {segment.count} of {total}
              </Text>
            </HStack>
          ))}
        </HStack>
      )}
    </VStack>
  );
}
