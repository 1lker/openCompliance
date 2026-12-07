import { ListItem } from "@astryxdesign/core/List";
import { Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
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
      <Rows aria-label="Pinned Prowler scanner results">
        {items.map(({ controlId, evidence }) => (
          <ListItem
            key={`${controlId}:${evidence.id}`}
            align="start"
            label={
              <WrittenText>
                Prowler {evidence.scannerVersion} · {evidence.checkId}
              </WrittenText>
            }
            description={<ProwlerEvidenceMetadata controlId={controlId} evidence={evidence} />}
          />
        ))}
      </Rows>
    </Region>
  );
}
