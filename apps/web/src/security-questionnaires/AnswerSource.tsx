import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatNumber, i18n } from "../i18n";
import { translate } from "../i18n/privacy";
import { DateText } from "../ui/DateText";
import { InlineFacts, RowGroup, RowGroups, Rows } from "../ui/layout";
import type { AnswerOrigin, SecurityQuestion } from "./transport";

/** Why the source was suggested: the topics it shares with the question, or its words. */
function reasonText(question: SecurityQuestion): string {
  // A topic this version of the app has no name for is left out rather than shown as an ID.
  const topics = question.matchedTopics
    .map((topic) => translate(`questionnaires.topic.${topic}`, { defaultValue: "" }))
    .filter((name) => name !== "");
  return topics.length > 0
    ? translate("questionnaires.sameTopics", { topics: new Intl.ListFormat(i18n.language, { type: "unit" }).format(topics) })
    : translate("questionnaires.sameWords");
}

/** The name of an answer's language, in the reader's own. */
export function languageName(code: string): string {
  return new Intl.DisplayNames(i18n.language, { type: "language" }).of(code) ?? code;
}

/** The earlier questionnaire a library answer was imported from: who it was given to and when. */
export function OriginText({ origin }: { origin: AnswerOrigin }) {
  return (
    <Trans ns="privacy" i18nKey={origin.isEdited ? "questionnaires.originEdited" : "questionnaires.origin"}
      values={{ name: origin.givenTo }} components={{ name: <bdi />, date: <DateText value={origin.answeredOn} /> }} />
  );
}

/** Only who it was given to, where the day stands elsewhere in the row. */
export function OriginName({ origin }: { origin: AnswerOrigin }) {
  return <Trans ns="privacy" i18nKey="questionnaires.originName" values={{ name: origin.givenTo }} components={{ name: <bdi /> }} />;
}

/** Under an answer the person just took from the library: the question it was written for. */
export function LibrarySource({ title, origin }: { title: string; origin: AnswerOrigin | null }) {
  const { t } = useTranslation("privacy");
  return (
    <Sources heading={t("questionnaires.fromLibrary")}>
      <ListItem label={<Text dir="auto">{title}</Text>} description={origin && <OriginText origin={origin} />} />
    </Sources>
  );
}

/** Under a stored answer: the record it came from and why that record was suggested, or what an AI draft was written from. */
export function AnswerSource({ question }: { question: SecurityQuestion }) {
  const { t } = useTranslation("privacy");
  if (!question.source) return null;
  if (question.source === "draft") {
    return (
      <Sources heading={t("questionnaires.fromDraft")}>
        {(question.draftSources ?? []).map(({ kind, id, title, revision, origin }) => (
          <ListItem key={`${kind}:${id}`} label={<Text dir="auto">{title}</Text>}
            description={<InlineFacts items={[
              revision != null
                ? t("aiDraft.revision", { source: t(`aiDraft.${kind}`), revision: formatNumber(revision) })
                : t(`aiDraft.${kind}`),
              origin && <OriginText key="origin" origin={origin} />,
            ]} />} />
        ))}
      </Sources>
    );
  }
  const reason = question.state === "suggested" ? reasonText(question) : undefined;
  const revision = question.source === "policy" && question.sourcePolicyRevision
    ? t("aiDraft.revision", { source: t("aiDraft.policy"), revision: formatNumber(question.sourcePolicyRevision) })
    : undefined;
  return (
    <Sources heading={t(question.source === "library" ? "questionnaires.fromLibrary" : "questionnaires.fromPolicy")}>
      {question.sourceTitle && (
        <ListItem label={<Text dir="auto">{question.sourceTitle}</Text>}
          description={<InlineFacts items={[question.sourceOrigin && <OriginText key="origin" origin={question.sourceOrigin} />, revision, reason]} />} />
      )}
    </Sources>
  );
}

/** The records an answer came from, as rows under a line that says how it was made. */
function Sources({ heading, children }: { heading: string; children: ReactNode }) {
  return (
    <RowGroups>
      <RowGroup label={heading}>
        {children && <Rows aria-label={heading}>{children}</Rows>}
      </RowGroup>
    </RowGroups>
  );
}
