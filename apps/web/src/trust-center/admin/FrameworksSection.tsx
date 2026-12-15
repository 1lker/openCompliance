import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { workspaceHref } from "../../routes/paths";
import { DividerRows } from "../../ui/layout";
import { Region } from "../../ui/Region";
import type { PublicFramework } from "../types";

/** DESIGN.md pattern 18 (Region toggle): the active frameworks the public page can list. */
export default function FrameworksSection({
  enabled,
  frameworks,
  busy,
  onTurnOn,
  onTurnOff,
}: {
  enabled: boolean;
  frameworks: readonly PublicFramework[];
  busy: boolean;
  onTurnOn: () => void;
  onTurnOff: () => void;
}) {
  return (
    <Region
      title="Frameworks"
      meta={!enabled ? "Hidden" : undefined}
      description={<>Active frameworks from <Link href={workspaceHref("frameworks")} hasUnderline>Frameworks</Link>.</>}
      actions={!enabled ? (
        <Button label="Turn on" variant="secondary" isLoading={busy} isDisabled={busy} onClick={onTurnOn} />
      ) : undefined}
      menu={enabled ? (
        <MoreMenu
          label="Framework list actions"
          alignment="end"
          items={[{ label: "Turn off", isDisabled: busy, onClick: onTurnOff }]}
        />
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
          {frameworks.map((framework, index) => (
            <Text key={`${index}:${framework.name}`}><bdi>{framework.name}</bdi></Text>
          ))}
        </DividerRows>
      )}
    </Region>
  );
}
