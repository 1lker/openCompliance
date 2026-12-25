import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { InlineFacts, TextLink, Timeline, TimelineEntry } from "../ui/layout";
import { Person } from "../ui/Person";
import { progressFacts, versionDateFact, versionText, VersionStateText } from "./labels";
import type { VersionSummary } from "./transport";

/**
 * Every version of the assessment, newest first, on the shared timeline: the version and its state, who completed or
 * opened it and when, and how far it got. Each version but the one on the page, which is
 * marked as shown, opens the assessment at that version; a completed one reads only.
 */
export function VersionsTab({ versions, shownVersion, hrefFor }: {
  versions: readonly VersionSummary[];
  shownVersion: number;
  hrefFor: (version: number) => string;
}) {
  const { t } = useTranslation("privacy");
  return (
    <Timeline aria-label={t("hipaa.tabs.versions")}>
      {versions.map((version) => (
        <TimelineEntry
          key={version.version}
          icon={version.state === "completed" ? "oc:statusOn" : "oc:draft"}
          tone={version.state === "completed" ? "success" : undefined}
          title={version.version === shownVersion
            ? <Text weight="semibold" aria-current="true">{versionText(version.version)}</Text>
            : <TextLink href={hrefFor(version.version)}>{versionText(version.version)}</TextLink>}
          status={(
            <>
              <VersionStateText state={version.state} />
              {version.version === shownVersion && <Text color="secondary">{t("hipaa.shownVersion")}</Text>}
            </>
          )}
          at={versionDateFact(version)}
          by={[<Person key="person" person={version.completedBy ?? version.openedBy} inline />]}
        >
          <Text as="p" color="secondary"><InlineFacts items={progressFacts(version)} /></Text>
        </TimelineEntry>
      ))}
    </Timeline>
  );
}
