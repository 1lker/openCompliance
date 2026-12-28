/**
 * The stylesheets the first page of the app and of the public Trust Center are drawn with, in cascade order. They are
 * listed here, loaded by `main.tsx`, because those two load as separate code: a stylesheet imported by only one of
 * them would arrive after `motion.css` and `states/states.css` and win over them. The build
 * fails while one of theirs is missing here. A screen that loads later brings its own stylesheets with it.
 */
import "@fontsource-variable/inter/opsz.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "@astryxdesign/theme-neutral/theme.css";
import "./layout/back-link.css";
import "./ui.css";
import "./layout/actions.css";
import "./layout/inner-nav.css";
import "./layout/record-page.css";
import "./layout/page.css";
import "./layout/home-cards.css";
import "./shell.css";
import "./layout/public-portal.css";
import "./appearance-picker.css";
import "./layout/requirement-outline.css";
import "./layout/readiness-rows.css";
import "./forms/fields.css";
import "./overlay/panel.css";
import "./layout/outcome-panel.css";
import "./layout/decision-rows.css";
import "./layout/proof-rows.css";
import "./layout/aside-section.css";
import "./settings-dialog.css";
import "./person-avatar.css";
import "./layout/row-facts.css";
import "./layout/timeline.css";
import "./layout/message-entry.css";
import "./layout/record-texts.css";
import "./forms/markdown.css";
import "./displayOptions.css";
import "./people/owner-field.css";
import "./layout/fact-pills.css";
import "./account-menu.css";
import "./large-text.css";
import "./motion.css";
import "./states/states.css";
import "./start-failure.css";
