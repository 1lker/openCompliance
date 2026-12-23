import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { useState, type ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import { languageNames, loadLanguage } from "../i18n";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import TrainingDrawer from "./TrainingDrawer";
import { useMissingInput } from "../ui/forms/useMissingInput";

export type Lesson = { title: string; body: string };

/** Only the copy goes into the training. Changing the catalogue never changes an assignment. */
export default function TrainingCatalogue(props: Omit<ComponentProps<typeof TrainingDrawer>, "training" | "lesson">) {
  const { t, i18n } = useTranslation("people");
  const [language, setLanguage] = useState(i18n.language === "tr" ? "tr" : "en");
  const toast = useActionToast();
  const [selected, setSelected] = useState("");
  const [lesson, setLesson] = useState<Lesson | null>(null);
  const lessons = t("trainingLessons", { lng: language, returnObjects: true }) as Record<string, Lesson>;

  function showLessonsIn(value: string) {
    loadLanguage(value).then(() => setLanguage(value), () => {
      toast.failed(t("shell-home:languageFailed", { language: languageNames[value === "tr" ? "tr" : "en"] }));
    });
  }

  const { showMissing, missingStatus } = useMissingInput(selected ? null : ["topic", t("catalogue.choose")]);

  if (lesson) return <TrainingDrawer {...props} training={null} lesson={lesson} />;

  return (
    <FormDrawer
      title={t("catalogue.title")}
      onClose={props.onClose}
      onSubmit={() => setLesson(lessons[selected] ?? null)}
      submitLabel={t("catalogue.review")}
      onMissing={showMissing}
      isDirty={false}
      isSubmitting={false}
    >
      <Selector
        label={t("catalogue.language")}
        options={["en", "tr"].map((value) => ({ value, label: t(`catalogue.${value}`) }))}
        value={language}
        onChange={(value) => showLessonsIn(value ?? language)}
      />
      <RadioList label={t("catalogue.topic")} status={missingStatus("topic")} value={selected} onChange={setSelected}>
        {Object.entries(lessons).map(([key, item]) => (
          <RadioListItem key={key} value={key} label={item.title} />
        ))}
      </RadioList>
    </FormDrawer>
  );
}
