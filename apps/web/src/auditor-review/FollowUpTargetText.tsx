import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import type { FollowUpTargetDisplay } from "./types";

/** What a follow-up points at: a label, not a status, so it is plain text. */
export function FollowUpTargetText({ target }: { target: FollowUpTargetDisplay }) {
  if (target.kind === "check_wide") return <Text type="body" color="secondary">Check-wide</Text>;
  return (
    <Text type="body" color="secondary">
      {target.kind === "observation_labeled"
        ? <>Observation: {target.label} (<Code size="inherit">{target.observationId}</Code>)</>
        : <>Observation <Code size="inherit">{target.observationId}</Code></>}
    </Text>
  );
}
