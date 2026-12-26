import { Trans, useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { DateText } from "../ui/DateText";
import { FoldedRows, InlineFacts, ListRow, Rows } from "../ui/layout";
import { StatusMark } from "../ui/status/StatusMark";
import { STATED_SETTINGS, type ComputerStatement, type StatedAnswer, type StatedSettingName } from "./computerStatements";
import { platformLabels } from "./deviceSettings";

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

/** Every setting a person did not answer yes to, or that they answered yes to all. */
function everyAnswer(statement: ComputerStatement): string[] {
  const open = [...answered(statement, "no"), ...answered(statement, "unsure")];
  return open.length > 0 ? open : [translate("ownComputer.saidYes")];
}

/**
 * The settings a person did not answer yes to, each with the answer, without the one the row's mark already names. The
 * mark of an expired statement names none, so its answers all stand here.
 */
export function openAnswers(statement: ComputerStatement): string[] {
  if (!statement.current) return everyAnswer(statement);
  const no = answered(statement, "no");
  const unsure = answered(statement, "unsure");
  if (no.length === 1) return unsure;
  return no.length === 0 && unsure.length === 1 ? [] : [...no, ...unsure];
}

/**
 * What a person answered about their computer, in words that stay an answer ("Screen lock: no", "Yes to all"): it is
 * never the green mark or the wording of a setting that a device manager reports. Answers that no longer stand read
 * "Expired", also when nobody asks for new ones.
 */
export function StatedAnswersMark({ statement }: { statement: ComputerStatement }) {
  const { t } = useTranslation("people");
  if (!statement.current) return <StatusMark form="attention" label={t("ownComputer.expired")} />;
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

/** What a person answered before the answers that count now, newest first, folded; nothing when there is none. */
export function EarlierAnswers({ statements }: { statements: readonly ComputerStatement[] | null }) {
  const { t } = useTranslation("people");
  if (!statements || statements.length === 0) return null;
  return (
    <FoldedRows label={t("ownComputer.earlier")}>
      <Rows aria-label={t("ownComputer.earlier")}>
        {statements.map((statement, index) => (
          <ListRow
            key={`${statement.statedAt}-${index}`}
            wrapMeta
            title={<Trans ns="people" i18nKey="ownComputer.statedOn" components={{ date: <DateText value={statement.statedAt} /> }} />}
            meta={<InlineFacts items={[platformLabels[statement.platform], ...everyAnswer(statement)]} />}
          />
        ))}
      </Rows>
    </FoldedRows>
  );
}
