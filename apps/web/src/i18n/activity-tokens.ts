import { i18n } from "./index";

// Helpers and event maps resolve their labels in the current language on each read.
export const translate = i18n.getFixedT(null, "activity-tokens");
