import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { useClipboard } from "@astryxdesign/core/hooks";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { releaseQuery } from "../about/release";
import { Actions, ContentStack, Facts, MachineText } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { FormDialog } from "../ui/overlay/Dialogs";
import type { WorkspaceView } from "../workspace-session/types";
import { FEEDBACK_KINDS, reportDetails, reportHref, type FeedbackKind } from "./report";

/**
 * Leads to the right page of this project's GitHub: a bug report, a discussion, or the private form for a security
 * problem. Nothing is published until the member submits it there. The dialog shows every value it fills in, and stays open after GitHub opened in a
 * new tab, so where GitHub cannot be reached the member still has the link to use elsewhere.
 */
export default function FeedbackDialog({ view, onClose }: { view?: WorkspaceView; onClose: () => void }) {
  const { t, i18n } = useTranslation("shell-home");
  const [kind, setKind] = useState<FeedbackKind>("bug");
  const [copyFailed, setCopyFailed] = useState(false);
  const { copy, isCopied } = useClipboard({ announce: t("shell.linkCopied") });
  const release = useQuery(releaseQuery);
  const filledId = useId();
  const details = reportDetails(view, i18n.language, release.data);
  const href = reportHref(kind, details);

  return (
    <FormDialog
      title={t("feedback.title")}
      isDirty={false}
      submitLabel={t("feedback.continue")}
      onSubmit={() => window.open(href, "_blank", "noopener,noreferrer")}
      onClose={onClose}
    >
      <RadioList
        label={t("feedback.kind")}
        value={kind}
        onChange={(value) => setKind(FEEDBACK_KINDS.find((known) => known === value) ?? "bug")}
      >
        {FEEDBACK_KINDS.map((option) => (
          <RadioListItem key={option} value={option} label={t(`feedback.${option}`)} description={t(`feedback.${option}Hint`)} />
        ))}
      </RadioList>
      <Text as="p">{t(kind === "security" ? "feedback.private" : "feedback.public")}</Text>
      {kind !== "security" && (
        <ContentStack as="section" aria-labelledby={filledId}>
          <Heading level={3} id={filledId}>{t("feedback.filled")}</Heading>
          <Facts
            placement="strip"
            items={[
              {
                label: t("about.version"),
                value: details.version ?? (release.isError ? t("setup.notAvailable") : t("about.checking")),
              },
              { label: t("feedback.page"), value: details.page },
              { label: t("feedback.browser"), value: details.browser },
              { label: t("feedback.language"), value: details.language },
            ]}
          />
        </ContentStack>
      )}
      <ContentStack>
        <Text as="p" color="secondary" role="status">{t(copyFailed ? "feedback.copyFailed" : "feedback.blocked")}</Text>
        {copyFailed && <TextLink href={href} isExternalLink><MachineText>{href}</MachineText></TextLink>}
        <Actions>
          <Button
            variant="secondary"
            label={isCopied ? t("shell.linkCopied") : t("shell.copyLink")}
            onClick={() => void copy(href).then((copied) => setCopyFailed(!copied))}
          />
        </Actions>
      </ContentStack>
    </FormDialog>
  );
}
