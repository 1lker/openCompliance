import { formOf, StatusMark } from "./StatusMark";

/** Where a stage of the setup checklist stands, from the states of its steps. */
export type SetupStageState = "done" | "in_progress" | "not_started";

type SetupStageForm = { label: string; form: "done" | "progress" | "plain" };

/** Every step done is done; a stage with work recorded is under way; a stage with nothing recorded is a plain word. */
export const SETUP_STAGE_FORMS: Record<SetupStageState, SetupStageForm> = {
  done: { label: "Done", form: "done" },
  in_progress: { label: "In progress", form: "progress" },
  not_started: { label: "Not started", form: "plain" },
};

export function SetupStageText({ state }: { state: SetupStageState }) {
  const { label, form }: SetupStageForm = formOf(SETUP_STAGE_FORMS, state);
  return <StatusMark form={form} label={label} />;
}
