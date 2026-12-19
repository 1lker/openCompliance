import { BookOpen, Code } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Actions } from "./layout/Actions";
import { ActionLink } from "./layout/ActionLink";
import { TextLink } from "./layout/TextLink";

const DOCS_SITE_URL = "https://1lker.github.io/openCompliance/docs";
const DOCS_SOURCE_URL = "https://github.com/1lker/openCompliance/blob/main/docs";

/** One guide section in both places it is published: the docs site, and its Markdown source on GitHub. */
export type Guide = { site: string; source: string };

/**
 * A guide in `docs/` (`connector-setup`, `notifications`), on one of its headings when `anchor` names it. The
 * docs site and GitHub derive a heading's anchor the same way, so one anchor serves both addresses.
 */
export function guide(page: string, anchor?: string | null): Guide {
  const fragment = anchor ? `#${anchor}` : "";
  return { site: `${DOCS_SITE_URL}/${page}/${fragment}`, source: `${DOCS_SOURCE_URL}/${page}.md${fragment}` };
}

/**
 * The way to a guide as a step on its own: the docs site first, under the caller's label, and the same section on
 * GitHub second. Both open in a new tab.
 */
export function GuideLinks({ guide: target, label, isFlush = false, inRow }: { inRow?: boolean; guide: Guide; label: string; isFlush?: boolean }) {
  const { t } = useTranslation("shell-home");
  return (
    <Actions isFlush={isFlush}>
      <ActionLink rowIcon={inRow ? BookOpen : undefined} href={target.site} label={label} isExternal />
      <ActionLink rowIcon={inRow ? Code : undefined} href={target.source} label={t("states.guideOnGitHub")} isExternal />
    </Actions>
  );
}

/** The same two addresses inside a sentence or a fact: the label links the docs site, and GitHub follows it. */
export function GuideTextLinks({ guide: target, label }: { guide: Guide; label: string }) {
  const { t } = useTranslation("shell-home");
  return (
    <>
      <TextLink href={target.site} isExternalLink type="inherit" color="inherit">{label}</TextLink>
      {" ("}
      <TextLink href={target.source} isExternalLink type="inherit" color="inherit">{t("states.guideOnGitHub")}</TextLink>
      {")"}
    </>
  );
}

/** The setup guide of a page's first-use state, as the not-connected state of a connector offers it. */
export function SetupGuideLinks({ guide: target, isFlush = false }: { guide: Guide; isFlush?: boolean }) {
  const { t } = useTranslation("shell-home");
  return <GuideLinks isFlush={isFlush} guide={target} label={t("states.guide")} />;
}
