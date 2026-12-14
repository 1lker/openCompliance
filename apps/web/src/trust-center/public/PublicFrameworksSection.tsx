import { Text } from "@astryxdesign/core/Text";
import { DividerRows } from "../../ui/layout";
import { Region } from "../../ui/Region";
import type { PublicFramework } from "./types";

/** Public list of the frameworks this organization runs its compliance program against. */
export function PublicFrameworksSection({ frameworks }: { frameworks: readonly PublicFramework[] }) {
  return (
    <Region
      title="Frameworks"
      level={2}
      description="The standards this organization tracks its controls against."
    >
      <DividerRows as="ul" aria-label="Frameworks">
        {frameworks.map((framework, index) => (
          <Text key={`${index}:${framework.name}`}><bdi>{framework.name}</bdi></Text>
        ))}
      </DividerRows>
    </Region>
  );
}
