import { formatCount } from "../../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { DividerRows, InlineRow, ItemLines, RowSection, RowWithAction } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { SetupStageText } from "../../ui/status/SetupStageText";
import type { TrustCenterOverview } from "../types";

/** The heading a Trust Center starts with (`DEFAULT_TITLE` on the server). It does not say whose page it is. */
export const STARTING_HEADING = "Trust Center";

export type ReadyStep = "heading" | "summary" | "document" | "contact" | "privacy";

const steps: { key: ReadyStep; title: string; action?: string }[] = [
  { key: "heading", title: "ready.heading", action: "ready.editHeading" },
  { key: "summary", title: "ready.summary", action: "ready.addSummary" },
  { key: "document", title: "ready.document", action: "ready.viewDocuments" },
  { key: "contact", title: "ready.email", action: "ready.addEmail" },
  { key: "privacy", title: "ready.privacy", action: "ready.addPrivacy" },
];

/** Which of the steps a visitor needs before the page is worth sharing are done. */
export function readySteps(overview: TrustCenterOverview): Record<ReadyStep, boolean> {
  return {
    heading: overview.settings.title.trim() !== STARTING_HEADING,
    summary: Boolean(overview.settings.summary?.trim()),
    document: overview.documents.some((doc) => doc.status === "published"),
    contact: Boolean(overview.settings.contactEmail),
    privacy: Boolean(overview.settings.privacyUrl),
  };
}

/**
 * DESIGN.md pattern 18 (Region with rows), in the shape of Home's setup checklist: what the public
 * page still needs before it is worth sharing.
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
  const { t } = useTranslation("trust-center");
  const done = readySteps(overview);
  const remaining = steps.filter((step) => !done[step.key]).length;
  const progress = t("ready.progress", { done: formatCount(steps.length - remaining), total: formatCount(steps.length) });
  const rows = (
    <DividerRows as="ul" aria-label={t("ready.title")}>
      {steps.map((step) => (
        <RowWithAction
          key={step.key}
          summary={(
            <ItemLines
              lead={(
                <InlineRow>
                  <Text as="span">{t(step.title)}</Text>
                  {/* A step still to do already shows its button; only a done step needs a mark. */}
                  {done[step.key] && <SetupStageText state="done" />}
                </InlineRow>
              )}
            />
          )}
          action={!done[step.key] && step.action ? (
            <Button label={t(step.action)} variant="secondary" isDisabled={busy} onClick={() => onOpen(step.key)} />
          ) : undefined}
        />
      ))}
    </DividerRows>
  );
  // Nothing left to do: the finished steps fold into one line, so the page opens on its settings.
  if (remaining === 0) return <RowSection label={t("ready.title")} meta={<Text type="supporting" color="secondary">{progress}</Text>} defaultIsOpen={false}>{rows}</RowSection>;
  return <Region title={t("ready.title")} meta={progress}>{rows}</Region>;
}
