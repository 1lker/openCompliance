import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { StatusMark } from "../ui/status/StatusMark";
import { STATED_SETTINGS, type ComputerStatement, type StatedAnswer, type StatedSettingName } from "./computerStatements";

export const settingLabels: Record<StatedSettingName, string> = {
  get diskEncryption() { return translate("deviceList.diskEncryption"); },
  get screenLock() { return translate("deviceList.screenLock"); },
  get updates() { return translate("ownComputer.updates"); },
  get malwareProtection() { return translate("ownComputer.malwareProtection"); },
};

export const answerLabels: Record<StatedAnswer, string> = {
  get yes() { return translate("ownComputer.yes"); },
  get no() { return translate("ownComputer.no"); },
  get unsure() { return translate("ownComputer.unsure"); },
};

function answered(statement: ComputerStatement, answer: StatedAnswer): string[] {
  return STATED_SETTINGS.filter((setting) => statement[setting] === answer)
    .map((setting) => translate("ownComputer.settingAnswer", { setting: settingLabels[setting], answer: answerLabels[answer] }));
}

/** The settings a person did not answer yes to, each with the answer, without the one the row's mark already names. */
export function openAnswers(statement: ComputerStatement): string[] {
  const no = answered(statement, "no");
  const unsure = answered(statement, "unsure");
  if (no.length === 1) return unsure;
  return no.length === 0 && unsure.length === 1 ? [] : [...no, ...unsure];
}

/**
 * What a person answered about their computer, in words that stay an answer ("Screen lock: no", "Yes to all"): it is
 * never the green mark or the wording of a setting that a device manager reports.
 */
export function StatedAnswersMark({ statement }: { statement: ComputerStatement }) {
  const { t } = useTranslation("people");
  const no = answered(statement, "no");
  const unsure = answered(statement, "unsure");
  if (no.length > 0) {
    return <StatusMark form="attention" label={no.length === 1 ? no[0]! : t("ownComputer.saidNo", { count: no.length, value: inlineCount(no.length) })} />;
  }
  if (unsure.length > 0) {
    return <StatusMark form="plain" label={unsure.length === 1 ? unsure[0]! : t("ownComputer.saidUnsure", { count: unsure.length, value: inlineCount(unsure.length) })} />;
  }
  return <StatusMark form="plain" label={t("ownComputer.saidYes")} />;
}
