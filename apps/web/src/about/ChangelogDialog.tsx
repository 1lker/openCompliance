import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { InlineRow } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { Notice } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { changelogQuery, RELEASES_URL, type ReleaseNotes } from "./changelog";
import { releaseLabel, releaseQuery } from "./release";

const MarkdownText = lazy(() => import("../ui/forms/MarkdownEditorPreview").then((module) => ({ default: module.MarkdownText })));

function Release({ release, isOpenAtFirst }: { release: ReleaseNotes; isOpenAtFirst: boolean }) {
  const { t } = useTranslation("shell-home");
  const [isOpen, setOpen] = useState(isOpenAtFirst);
  return (
    <Collapsible
      isOpen={isOpen}
      onOpenChange={setOpen}
      trigger={(
        <InlineRow>
          <Text as="span" weight="semibold">{release.version ?? t("help.unreleased")}</Text>
          {release.day && <Text as="span" type="supporting" color="secondary"><DateText value={release.day} /></Text>}
        </InlineRow>
      )}
    >
      {isOpen && (
        <Suspense fallback={<RegionSkeleton label={t("help.loading")} />}>
          {/* The notes are written in English, whatever language the app is read in. */}
          <MarkdownText text={release.notes} language="en" />
        </Suspense>
      )}
    </Collapsible>
  );
}

/**
 * The notes of every release up to the one that is running, from the server itself. It opens on `release`, or on the
 * newest part.
 */
export default function ChangelogDialog({ release, onClose }: { release?: string; onClose: () => void }) {
  const { t } = useTranslation("shell-home");
  const changelog = useQuery(changelogQuery);
  const running = useQuery(releaseQuery).data;
  const first = changelog.data?.find(({ version }) => version === release) ?? changelog.data?.[0];
  return (
    <InfoDialog
      title={t("help.changelog")}
      subtitle={running && t("help.running", { version: releaseLabel(running) })}
      footer={(
        <>
          <ActionLink href={RELEASES_URL} label={t("help.onGitHub")} isExternal />
          <Button variant="secondary" label={t("dialog.close")} onClick={onClose} />
        </>
      )}
      onClose={onClose}
    >
      {changelog.isPending && <RegionSkeleton label={t("help.loading")} rows={5} />}
      {changelog.isError && (
        <Notice
          status="error"
          title={t("help.failed")}
          action={<Button variant="secondary" label={t("shell.retry")} isLoading={changelog.isFetching} onClick={() => void changelog.refetch()} />}
        />
      )}
      {changelog.data?.map((notes) => (
        <Release key={notes.version ?? "unreleased"} release={notes} isOpenAtFirst={notes === first} />
      ))}
    </InfoDialog>
  );
}
