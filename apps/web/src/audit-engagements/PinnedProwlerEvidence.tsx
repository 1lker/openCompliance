import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { Region } from "../ui/Region";
import ProwlerEvidenceMetadata from "./ProwlerEvidenceMetadata";
import type { SelectedProwlerEvidence } from "./types";

/** Renders frozen Prowler scanner projections returned on engagement detail without reading operator catalogs. */
export default function PinnedProwlerEvidence({
  items,
  headingLevel = 3,
}: {
  items: readonly SelectedProwlerEvidence[];
  headingLevel?: 2 | 3;
}) {
  if (items.length === 0) return null;

  return (
    <Region
      title={`Pinned Prowler scanner results (${items.length})`}
      headingId="pinned-prowler-evidence-heading"
      level={headingLevel}
      description="Frozen scanner projections captured when this engagement was created. Scanner reported verdicts, collection coverage, and freshness at import remain separate from control readiness and reviewer disposition."
    >
      <List hasDividers edge="flush" aria-label="Pinned Prowler scanner results">
        {items.map(({ controlId, evidence }) => (
          <ListItem
            key={`${controlId}:${evidence.id}`}
            align="start"
            label={
              <Text className="oc-written-text">
                Prowler {evidence.scannerVersion} · {evidence.checkId}
              </Text>
            }
            description={<ProwlerEvidenceMetadata controlId={controlId} evidence={evidence} />}
          />
        ))}
      </List>
    </Region>
  );
}
