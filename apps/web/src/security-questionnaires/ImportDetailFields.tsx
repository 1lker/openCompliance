import type { ISODateString } from "@astryxdesign/core/Calendar";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useTranslation } from "react-i18next";
import { isControlDate } from "../controls/transport";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";

/** Who the answers of an import were given to and when. */
export type ImportDetails = { givenTo: string; answeredOn: ISODateString | undefined };
export type ImportDetailProblems = Partial<Record<keyof ImportDetails, string>>;

/** The first day an answer may be from, as the server checks it. */
const FIRST_DAY = "2000-01-01";

/** The latest day that has begun anywhere (UTC+14). */
function latestDay(): string {
  return new Date(Date.now() + 14 * 60 * 60 * 1000).toISOString().slice(0, 10);
}

/** What has to be put right before the details can be saved, as translation keys. */
export function importDetailProblems({ givenTo, answeredOn }: ImportDetails): ImportDetailProblems {
  const problems: ImportDetailProblems = {};
  const name = trimProgramText(givenTo);
  if (!isValidText(name, TITLE_MAX) || name.includes("\n")) problems.givenTo = "questionnaires.import.nameCustomer";
  if (!answeredOn || !isControlDate(answeredOn)) problems.answeredOn = "questionnaires.import.chooseDate";
  else if (answeredOn < FIRST_DAY || answeredOn > latestDay()) problems.answeredOn = "questionnaires.import.pastDate";
  return problems;
}

/** The two details every answer of an import shows, where it is imported and where they are corrected. */
export function ImportDetailFields({ value, problems, isDisabled, onChange }: {
  value: ImportDetails;
  problems: ImportDetailProblems;
  isDisabled: boolean;
  onChange: (change: Partial<ImportDetails>) => void;
}) {
  const { t } = useTranslation("privacy");
  const status = (field: keyof ImportDetails) => problems[field] ? { type: "error" as const, message: t(problems[field]) } : undefined;
  return (
    <>
      <TextInput label={t("questionnaires.import.givenTo")} labelTooltip={t("questionnaires.import.givenToHint")} value={value.givenTo}
        onChange={(givenTo) => onChange({ givenTo })} status={status("givenTo")} isDisabled={isDisabled} />
      <DateField label={t("questionnaires.import.answeredOn")} labelTooltip={t("questionnaires.import.answeredOnHint")} utcSuffix={false}
        value={value.answeredOn} onChange={(answeredOn) => onChange({ answeredOn })} status={status("answeredOn")} isDisabled={isDisabled} />
    </>
  );
}
