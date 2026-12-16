import { i18n } from "./index";

// Resolve non-component labels at the point of use so language changes also reach formatters.
export const translate = i18n.getFixedT(null, "incidents-actions-registers");
