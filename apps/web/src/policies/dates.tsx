import { DateText } from "../ui/DateText";

export {
  defaultPolicyHistoryDates,
  utcTodayIso,
  validatePolicyDecisionDates,
} from "./dateHelpers";

export function PolicyDate({ value, missing }: { value: string | null; missing: string }) {
  return value === null ? missing : <DateText value={value} />;
}
