import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { onLanguageFailure, visitorLanguageNames } from "../i18n";
import { useActionToast } from "../ui/feedback";

function Notice() {
  const { t } = useTranslation("shell-home");
  const { failed } = useActionToast();
  useEffect(() => onLanguageFailure((language) => {
    failed(t("languageFailed", { language: visitorLanguageNames[language] ?? language }));
  }), [failed, t]);
  return null;
}

/**
 * Says that the page stays in its language because the words of the one asked for could not be read. Once the page
 * does change language the notice starts over, which takes its toast away.
 */
export function LanguageFailureNotice() {
  const { i18n } = useTranslation();
  return <Notice key={i18n.language} />;
}
