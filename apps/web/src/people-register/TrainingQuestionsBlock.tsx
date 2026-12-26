import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { inlineCount } from "../i18n/people";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { OptionLines } from "../ui/forms/OptionRows";
import { ListRow, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import type { TrainingQuestionVersion } from "./transport";

/**
 * The questions a training ends with and their right answers. A completion names the version that was answered, so
 * every version stays readable here with the day it was written, also after the questions were changed or removed.
 */
export function TrainingQuestionsBlock({ versions, current }: {
  /** Newest first. */
  versions: readonly TrainingQuestionVersion[];
  /** The version people answer now; null when the training asks none. */
  current: number | null;
}) {
  const { t } = useTranslation("people");
  const [picked, setPicked] = useState<number | null>(null);
  const shown = versions.find((item) => item.version === picked) ?? versions[0];
  if (!shown) return null;
  const versionName = (version: number) => t("trainingPeek.questionVersion", { version: inlineCount(version) });
  return (
    <PeekBlock
      title={current === null ? t("trainingPeek.earlierQuestions") : t("trainingPeek.questions")}
      actions={versions.length > 1 ? (
        <Selector
          label={t("trainingPeek.versionShown")}
          isLabelHidden
          options={versions.map((item) => ({ value: String(item.version), label: `${versionName(item.version)} · ${formatDate(item.createdAt)}` }))}
          value={String(shown.version)}
          onChange={(value) => setPicked(Number(value))}
        />
      ) : <Text type="supporting" color="secondary">{versionName(shown.version)} · <DateText value={shown.createdAt} /></Text>}
    >
      <Rows aria-label={t("trainingPeek.questions")}>
        {shown.questions.map((item, at) => (
          <ListRow
            key={at}
            title={<Text><bdi>{item.question}</bdi></Text>}
            meta={<OptionLines options={item.options} right={item.answer} rightText={(answer) => t("trainingPeek.rightAnswer", { answer })} />}
            wrapMeta
          />
        ))}
      </Rows>
    </PeekBlock>
  );
}
