import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ToggleCard } from "../../ui/layout/SettingRow";
import { Text } from "@astryxdesign/core/Text";
import { DividerRows, InlineFact, InlineFacts, ItemLines } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { TrustFrameworkStatusText } from "../../ui/status/TrustFrameworkStatusText";
import type { TrustCenterDocument, TrustCenterFramework } from "../types";

/**
 * DESIGN.md pattern 18 (Region toggle): the active frameworks the public page can list, each with
 * the status the organisation states and the published document that proves it.
 */
export default function FrameworksSection({
  enabled,
  frameworks,
  documents,
  busy,
  onTurnOn,
  onTurnOff,
  onEdit,
}: {
  enabled: boolean;
  frameworks: readonly TrustCenterFramework[];
  documents: readonly TrustCenterDocument[];
  busy: boolean;
  onTurnOn: () => void;
  onTurnOff: () => void;
  onEdit: () => void;
}) {
  const titleOf = (id: string | null) => documents.find((doc) => doc.id === id && doc.status === "published")?.publicTitle;
  return (
    <>
      <ToggleCard title="Show frameworks" description="List active frameworks and their status on the public page."
        checked={enabled} disabled={busy} onChange={(next) => next ? onTurnOn() : onTurnOff()} />
      <Region
        title="Frameworks"
        actions={enabled && frameworks.length > 0 ? (
          <Button label="Edit status" variant="secondary" isDisabled={busy} onClick={onEdit} />
        ) : undefined}
      >
        {frameworks.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No active frameworks"
            description="Activate a framework to list it on the public Trust Center."
          />
        ) : (
          <DividerRows as="ul" aria-label="Active frameworks">
            {frameworks.map((framework) => {
              const certificate = titleOf(framework.certificateId);
              return (
                <ItemLines
                  key={framework.packId}
                  lead={<Text><bdi>{framework.name}</bdi></Text>}
                  supporting={framework.status || certificate ? (
                    <InlineFacts>
                      {framework.status && <InlineFact><TrustFrameworkStatusText state={framework.status} /></InlineFact>}
                      {certificate && <InlineFact><bdi>{certificate}</bdi></InlineFact>}
                    </InlineFacts>
                  ) : undefined}
                />
              );
            })}
          </DividerRows>
        )}
      </Region>
    </>
  );
}
