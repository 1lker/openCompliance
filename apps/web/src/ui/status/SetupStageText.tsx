import { Icon } from "@astryxdesign/core/Icon";
import { i18n } from "../../i18n";
import { formOf, StatusMark } from "./StatusMark";

/** Where a stage of the setup checklist stands, from the states of its steps. */
export type SetupStageState = "done" | "in_progress" | "not_started";

type SetupStageForm = { label: string; form: "done" | "progress" | "plain" };

/** Every step done is done; a stage with work recorded is under way; a stage with nothing recorded is a plain word. */
export const SETUP_STAGE_FORMS: Record<SetupStageState, SetupStageForm> = {
  done: { get label() { return i18n.t("shell-home:home.done"); }, form: "done" },
  in_progress: { get label() { return i18n.t("shell-home:home.inProgress"); }, form: "progress" },
  not_started: { get label() { return i18n.t("shell-home:home.notStarted"); }, form: "plain" },
};

export function SetupStageText({ state }: { state: SetupStageState }) {
  const { label, form }: SetupStageForm = formOf(SETUP_STAGE_FORMS, state);
  return <StatusMark form={form} label={label} />;
}

/** A single shape in the leading column, with the state spoken once. */
export function SetupStepMark({ state }: { state: SetupStageState }) {
  return (
    <span className="oc-setup-step-mark" role="img" aria-label={SETUP_STAGE_FORMS[state].label}>
      {state === "done" ? <Icon icon="check" size="sm" color="success" /> : (
        <svg viewBox="0 0 16 16" width="100%" height="100%" fill="none" stroke="currentColor" aria-hidden="true">
          <circle cx="8" cy="8" r="6" />
          {state === "in_progress" && <path d="M8 2a6 6 0 0 1 0 12Z" fill="var(--oc-current-ink)" stroke="none" />}
        </svg>
      )}
    </span>
  );
}
