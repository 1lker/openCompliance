import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import ProwlerEvidenceMetadata from "./ProwlerEvidenceMetadata";
import type { SelectedProwlerEvidence } from "./types";

/** Renders frozen Prowler scanner projections returned on engagement detail without reading operator catalogs. */
export default function PinnedProwlerEvidence({
  items,
}: {
  items: readonly SelectedProwlerEvidence[];
}) {
  if (items.length === 0) return null;

  return (
    <VStack as="section" aria-labelledby="pinned-prowler-evidence-heading" gap={3}>
      <Heading level={4} id="pinned-prowler-evidence-heading">
        Pinned Prowler scanner results ({items.length})
      </Heading>
      <Text as="p" type="supporting" color="secondary">
        Frozen scanner projections captured when this engagement was created. Scanner reported verdicts, collection coverage, and freshness at import remain separate from control readiness and reviewer disposition.
      </Text>
      <List hasDividers edge="flush" aria-label="Pinned Prowler scanner results">
        {items.map(({ controlId, evidence }) => (
          <ListItem
            key={`${controlId}:${evidence.id}`}
            align="start"
            label={
              <Text weight="semibold" className="engagements-prowler-title">
                Prowler {evidence.scannerVersion} · {evidence.checkId}
              </Text>
            }
            description={<ProwlerEvidenceMetadata controlId={controlId} evidence={evidence} />}
          />
        ))}
      </List>
    </VStack>
  );
}
