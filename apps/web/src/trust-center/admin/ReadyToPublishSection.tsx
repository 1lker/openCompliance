import { type LucideIcon, FilePenLine, Files, MailPlus, ShieldPlus } from "lucide-react";
import { RowActionButton } from "../../ui/RowAction";
import { formatCount } from "../../ui/format";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { DividerRows, InlineRow, ItemLines, RowWithAction } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { SetupStageText } from "../../ui/status/SetupStageText";
import type { TrustCenterOverview } from "../types";

export type ReadyStep = "summary" | "document" | "contact" | "privacy";

const steps: { key: ReadyStep; title: string; action?: string; icon: LucideIcon }[] = [
  { key: "summary", icon: FilePenLine, title: "ready.summary", action: "ready.addSummary" },
  { key: "document", icon: Files, title: "ready.document", action: "ready.viewDocuments" },
  { key: "contact", icon: MailPlus, title: "ready.email", action: "ready.addEmail" },
  { key: "privacy", icon: ShieldPlus, title: "ready.privacy", action: "ready.addPrivacy" },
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
  return (
    <Region title={t("ready.title")} meta={t("ready.progress", { done: formatCount(steps.length - remaining), total: formatCount(steps.length) })}>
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
              <RowActionButton rowIcon={step.icon} label={t(step.action)} variant="secondary" isDisabled={busy} onClick={() => onOpen(step.key)} />
            ) : undefined}
          />
        ))}
      </DividerRows>
    </Region>
  );
}
