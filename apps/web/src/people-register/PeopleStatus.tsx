import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { lifecycleEntry, type LifecycleState } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";

type PeopleKind = "hr_person" | "directory_person" | "training" | "screening"
  | "offboarding" | "offboarding_checklist" | "new_hire" | "new_hire_step" | "people_joins_roster";

/** Keep the shared lifecycle's visual treatment while translating the people-specific states. */
export function PeopleStatus<K extends PeopleKind>({ kind, state, detail }: {
  kind: K;
  state: LifecycleState<K>;
  detail?: ReactNode;
}) {
  const { t } = useTranslation("people");
  const entry = lifecycleEntry(kind, state);
  const label = t(`status.${kind}.${state}`, { defaultValue: entry.label });
  return entry.form === "plain"
    ? <StatusMark form="plain" label={label} icon={entry.icon} detail={detail} />
    : <StatusMark form={entry.form} label={label} detail={detail} />;
}
