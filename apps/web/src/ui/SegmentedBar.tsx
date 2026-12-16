import { Grid, GridSpan } from "@astryxdesign/core/Grid";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";

export type BarSegment = {
  /** What the segment counts, as its legend entry says it. */
  label: string;
  count: number;
  variant: "accent" | "success" | "warning" | "error" | "neutral";
};

/**
 * One bar split into the parts of a total, with a legend under it that gives every part's count as text
 * ("2 of 33"), also a part of zero, which the bar cannot draw. The bar is a picture of the legend and is hidden from
 * assistive technology; the legend is the content. The parts are plain fills on a grid of `total` equal tracks, so a
 * part's width is its share. A part of a state takes the muted fill of that state's badge (`error`, `warning`,
 * `success`), so the bar and the badges beside it read as one set; `accent` and `neutral` take the accent and neutral
 * fills. Where the parts are already listed beside the bar with their counts (Home's check results, each a link),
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
        <div className="oc-segment-bar" aria-hidden>
          <Grid columns={total} gap={0}>
            {drawn.map((segment) => (
              <GridSpan key={segment.label} columns={segment.count}>
                <span className="oc-segment" data-variant={segment.variant} />
              </GridSpan>
            ))}
          </Grid>
        </div>
      )}
      {hasLegend && (
        <HStack gap={3} wrap="wrap">
          {segments.map((segment) => (
            <HStack key={segment.label} gap={1} align="center">
              <span className="oc-segment-key" aria-hidden>
                <span className="oc-segment" data-variant={segment.variant} />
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
