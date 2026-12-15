import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { DividerRows, InlineRow, ItemLines, RowWithAction } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { SetupStageText } from "../../ui/status/SetupStageText";
import type { TrustCenterOverview } from "../types";

export type ReadyStep = "summary" | "document" | "contact" | "privacy";

const steps: { key: ReadyStep; title: string; action?: string }[] = [
  { key: "summary", title: "A summary under the heading", action: "Add summary" },
  { key: "document", title: "A published document" },
  { key: "contact", title: "A contact email", action: "Add contact email" },
  { key: "privacy", title: "A link to the privacy notice", action: "Add privacy notice" },
];

/** Which of the steps a visitor needs before the page is worth sharing are done. */
export function readySteps(overview: TrustCenterOverview): Record<ReadyStep, boolean> {
  return {
    summary: Boolean(overview.settings.summary?.trim()),
    document: overview.documents.some((doc) => doc.status === "published"),
    contact: Boolean(overview.settings.contactEmail),
    privacy: Boolean(overview.settings.privacyUrl),
  };
}

/**
 * DESIGN.md pattern 18 (Region with rows), in the shape of Home's setup checklist: what the public
 * page still needs before it is worth sharing. It shows only while something is missing.
 */
export default function ReadyToPublishSection({
  overview,
  busy,
  onOpen,
}: {
  overview: TrustCenterOverview;
  busy: boolean;
  onOpen: (step: ReadyStep) => void;
}) {
  const done = readySteps(overview);
  const remaining = steps.filter((step) => !done[step.key]).length;
  if (remaining === 0) return null;
  return (
    <Region title="Ready to share" meta={`${steps.length - remaining} of ${steps.length} done`}>
      <DividerRows as="ul" aria-label="Ready to share">
        {steps.map((step) => (
          <RowWithAction
            key={step.key}
            summary={(
              <ItemLines
                lead={(
                  <InlineRow>
                    <Text as="span">{step.title}</Text>
                    <SetupStageText state={done[step.key] ? "done" : "not_started"} />
                  </InlineRow>
                )}
              />
            )}
            action={!done[step.key] && step.action ? (
              <Button label={step.action} variant="secondary" isDisabled={busy} onClick={() => onOpen(step.key)} />
            ) : undefined}
          />
        ))}
      </DividerRows>
    </Region>
  );
}
