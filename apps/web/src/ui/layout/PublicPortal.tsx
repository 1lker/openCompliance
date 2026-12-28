import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState, type MouseEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ProductGlyph } from "./BrandMark";
import { Page } from "./Page";
import { TextLink } from "./TextLink";
import { PORTAL_MAIN_ID, PublicBrand, SkipToContent, usePageScrolled } from "./StandalonePage";
import "../ui.css";
import "./public-portal.css";

/**
 * How a public Trust Center is laid out. The organisation picks one; all three show the same sections.
 * - `classic`: a letter. A centred introduction, the frameworks as seals, then each section beside its title.
 * - `sidebar`: a handbook. The organisation and the list of sections on a panel that stays in view beside the text.
 * - `grid`: a dashboard. Every section a card, the introduction on a card filled with the organisation's accent.
 */
export const PUBLIC_DESIGNS = ["classic", "sidebar", "grid"] as const;
export type PublicDesign = (typeof PUBLIC_DESIGNS)[number];

/** One section the page links to, by the fragment of its heading, with how many things it lists. */
export type PublicNavItem = { href: string; label: string; count?: number };

/** How far under the top bar a section's heading counts as reached, in CSS px. */
const SECTION_REACHED_OFFSET = 120;

/**
 * The section the visitor is reading: the last one whose heading has passed under the top bar, the first one while its
 * heading is in the window under the introduction, and the last section once the page is scrolled to its end, so a
 * short last section is still marked.
 */
function useCurrentSection(nav: readonly PublicNavItem[] | undefined) {
  const [current, setCurrent] = useState<string>();
  const key = nav?.map((item) => item.href).join(" ") ?? "";
  useEffect(() => {
    const hrefs = key ? key.split(" ") : [];
    if (hrefs.length === 0) return;
    let frame = 0;
    const read = () => {
      frame = 0;
      const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
      let reached: string | undefined;
      hrefs.forEach((href, index) => {
        const top = document.getElementById(href.slice(1))?.getBoundingClientRect().top;
        if (top === undefined) return;
        if (top <= SECTION_REACHED_OFFSET || (index === 0 && top < window.innerHeight)) reached = href;
      });
      setCurrent(atEnd && window.scrollY > 0 ? hrefs.at(-1) : reached);
    };
    const schedule = () => { frame ||= requestAnimationFrame(read); };
    read();
    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule);
    return () => {
      if (frame) cancelAnimationFrame(frame);
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
    };
  }, [key]);
  return current;
}

function SectionNav({ nav, label, current, withCounts }: {
  nav: readonly PublicNavItem[];
  label?: string;
  current?: string;
  withCounts: boolean;
}) {
  return (
    <nav className="oc-portal-nav" aria-label={label}>
      {nav.map((item) => (
        <a
          key={item.href}
          href={item.href}
          className="oc-portal-nav-link"
          aria-current={current === item.href ? "location" : undefined}
        >
          <span className="oc-portal-nav-label">{item.label}</span>
          {withCounts && item.count ? <span className="oc-portal-nav-count">{item.count}</span> : null}
        </a>
      ))}
    </nav>
  );
}

/**
 * The public Trust Center in one of its three designs (DESIGN.md, "The public Trust Center"). Every design has the
 * bar (the organisation, the visitor's language and theme), the introduction (the title, the organisation's own
 * summary, its actions, how to reach it), the sections and a quiet footer. In the sidebar design the bar and the links
 * in it form the panel beside the text, and fold back into a top bar and a strip of links on a narrow window. The link of the section being read carries the current marker.
 */
export function PublicPortalFrame({
  design,
  isAccented = false,
  logo,
  name,
  tagline,
  nav,
  navLabel,
  languageMenu,
  appearanceMenu,
  title,
  actions,
  summary,
  meta,
  notice,
  footer,
  children,
}: {
  design: PublicDesign;
  /** The organisation chose an accent, so the sidebar design's panel stands on a tint of it. */
  isAccented?: boolean;
  /** The organisation's logo and its name; it takes the product name's place in the top bar. */
  logo?: { src: string; name: string };
  /** The organisation's name, shown in the top bar while it has no logo. */
  name?: string;
  /** What the page is, under the name: `Trust Center`. */
  tagline?: string;
  /** Links to the page's sections. */
  nav?: readonly PublicNavItem[];
  /** The accessible name of the section links. */
  navLabel?: string;
  languageMenu?: ReactNode;
  appearanceMenu?: ReactNode;
  /** The page's title, its only `h1`. */
  title: ReactNode;
  /** What a visitor can ask for: a questionnaire, a privacy request. */
  actions?: ReactNode;
  /** The organisation's own summary. */
  summary?: ReactNode;
  /** How to reach the organisation and when the page last changed (`PublicMeta`). */
  meta?: ReactNode;
  /** Optional status or error banner above the sections. */
  notice?: ReactNode;
  footer?: ReactNode;
  children?: ReactNode;
}) {
  const { t } = useTranslation("trust-visitor");
  const current = useCurrentSection(nav);
  const scrolled = usePageScrolled();
  const hasNav = nav !== undefined && nav.length > 0;
  const intro = (
    <div className="oc-portal-lede">
      <h1 className="oc-portal-title">{title}</h1>
      {summary && <div className="oc-portal-summary">{summary}</div>}
      {actions && <div className="oc-portal-actions">{actions}</div>}
      {meta}
    </div>
  );
  const isBeside = design === "sidebar";
  const bar = (
    <header role="banner" className="oc-portal-bar" data-scrolled={scrolled || undefined}>
      <div className="oc-portal-bar-inner">
        <PublicBrand logo={logo} name={name} tagline={tagline} />
        {hasNav && <SectionNav nav={nav} label={navLabel} current={current} withCounts={isBeside} />}
        <div className="oc-portal-controls">
          {languageMenu}
          {appearanceMenu}
        </div>
      </div>
    </header>
  );
  return (
    <Page type="portal" design={design}>
      <SkipToContent targetId={PORTAL_MAIN_ID} label={t("nav.skipToContent")} />
      {isBeside ? (
        <div className="oc-portal-side" data-accented={isAccented || undefined}>
          {bar}
        </div>
      ) : bar}
      <main role="main" className="oc-portal-main" id={PORTAL_MAIN_ID} tabIndex={-1}>
        {design !== "grid" && (
          <div className="oc-portal-hero">
            <div className="oc-portal-column">{intro}</div>
          </div>
        )}
        <div className="oc-portal-body">
          <div className="oc-portal-column">
            <div className="oc-portal-content">
              {notice}
              <div className="oc-portal-sections">
                {design === "grid" && <div className="oc-portal-hero">{intro}</div>}
                {children}
              </div>
            </div>
          </div>
        </div>
      </main>
      {footer && <footer className="oc-portal-foot"><ProductGlyph size={16} />{footer}</footer>}
    </Page>
  );
}

/**
 * One section of the page: its heading (the fragment the links point to), an optional line on what it lists, its one
 * action, then its content. The grid design frames the whole section as a card and draws the icon before the title.
 */
export function PublicSection({ id, title, icon, description, actions, children }: {
  id: string;
  title: string;
  /** Drawn before the title where the design frames the section as a card. */
  icon?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <section className="oc-portal-section" data-section={id} aria-labelledby={id}>
      <div className="oc-portal-section-head">
        <div className="oc-portal-section-heading">
          <div className="oc-portal-section-title-line">
            {icon && <span className="oc-portal-section-icon" aria-hidden="true">{icon}</span>}
            <h2 className="oc-portal-section-title" id={id}>{title}</h2>
          </div>
          {description && <Text as="p" color="secondary" className="oc-portal-section-description">{description}</Text>}
        </div>
        {actions && <div className="oc-portal-section-actions">{actions}</div>}
      </div>
      {children}
    </section>
  );
}

/** How to reach the organisation and when the page last changed: one line of small facts, each behind its icon. */
export function PublicMeta({ children }: { children?: ReactNode }) {
  return <ul className="oc-portal-meta">{children}</ul>;
}

export function PublicMetaItem({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return (
    <li className="oc-portal-meta-item">
      <span className="oc-portal-meta-icon" aria-hidden="true">{icon}</span>
      <Text color="secondary" className="oc-portal-meta-text">{children}</Text>
    </li>
  );
}

/** The framework tiles: as many to a row as fit, one to a row on a phone. */
export function PublicTileGrid({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-tiles" aria-label={ariaLabel}>{children}</ul>;
}

/**
 * One framework: its emblem, then its name, the status the organisation states and the published document that
 * proves it.
 */
export function PublicFrameworkTile({ emblem, name, status, proof }: {
  emblem: ReactNode;
  name: ReactNode;
  status?: ReactNode;
  proof?: ReactNode;
}) {
  return (
    <li className="oc-portal-tile">
      <div className="oc-portal-tile-emblem">{emblem}</div>
      <div className="oc-portal-tile-body">
        <div className="oc-portal-tile-name">
          <Text weight="semibold">{name}</Text>
          {proof && <Text type="supporting" color="secondary" className="oc-portal-tile-proof">{proof}</Text>}
        </div>
        {status && <div className="oc-portal-tile-status">{status}</div>}
      </div>
    </li>
  );
}

/** The security commitments of one group. */
export function PublicCardGrid({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-cards" aria-label={ariaLabel}>{children}</ul>;
}

/**
 * One statement the organisation makes about itself: an icon tile, an optional small label saying what it is about,
 * a title and a few lines under it. Beside its group's name in the classic design, a row in the sidebar design, a list item in the grid.
 */
export function PublicCard({ icon, label, title, children }: {
  icon: ReactNode;
  label?: ReactNode;
  title: ReactNode;
  children?: ReactNode;
}) {
  return (
    <li className="oc-portal-card">
      <span className="oc-portal-card-icon" aria-hidden="true">{icon}</span>
      <span className="oc-portal-card-title">
        {label && <Text type="supporting" color="secondary" weight="medium">{label}</Text>}
        <Text weight="semibold">{title}</Text>
      </span>
      <div className="oc-portal-card-text">{children}</div>
    </li>
  );
}

/** The groups of security commitments, one after the other or side by side as the design has it. */
export function PublicCardGroups({ children }: { children?: ReactNode }) {
  return <div className="oc-portal-card-groups">{children}</div>;
}

/** Cards that belong together under one heading. */
export function PublicCardGroup({ title, children }: { title?: ReactNode; children?: ReactNode }) {
  return (
    <div className="oc-portal-card-group">
      {title && <h3 className="oc-portal-card-group-title">{title}</h3>}
      {children}
    </div>
  );
}

/** The rows of a document list: a list, its rows told apart by the space between them. */
export function PublicRows({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-rows" aria-label={ariaLabel}>{children}</ul>;
}

/**
 * One published document: an icon tile that says whether it opens at once or on request, what it is, the facts of its
 * file, and its one action at the end. The facts stand under the text, or in a column of their own in the sidebar
 * design. On a phone the action takes its own line under them.
 */
export function PublicDocumentRow({ icon, children, facts, action }: {
  icon: ReactNode;
  children: ReactNode;
  facts?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <li className="oc-portal-row">
      <span className="oc-portal-row-icon" aria-hidden="true">{icon}</span>
      <div className="oc-portal-row-text">{children}</div>
      {facts && <div className="oc-portal-row-facts">{facts}</div>}
      {action && <div className="oc-portal-row-action">{action}</div>}
    </li>
  );
}

/** Runs `onFetch` once per click, except for a click that opens the link elsewhere, which stays the browser's. */
function useFetchOnClick(href: string, onFetch: (href: string) => Promise<void>) {
  const [isFetching, setIsFetching] = useState(false);
  function click(event: MouseEvent) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (isFetching) return;
    setIsFetching(true);
    void onFetch(href).finally(() => setIsFetching(false));
  }
  return { isFetching, click };
}

/** A link in a sentence that saves a published file, fetched like `PublicDownload`'s. */
export function PublicFileLink({ href, onFetch, children, "aria-label": ariaLabel }: {
  href: string;
  onFetch: (href: string) => Promise<void>;
  children: ReactNode;
  "aria-label"?: string;
}) {
  const { click } = useFetchOnClick(href, onFetch);
  return <TextLink href={href} aria-label={ariaLabel} onClick={click}>{children}</TextLink>;
}

/**
 * Saves one published file under its own name. It is the row's one action, so it is drawn as the button `Request` is on
 * the rows beside it.
 */
export function PublicDownload({ href, fileName, label, onFetch, "aria-label": ariaLabel }: {
  href: string;
  /** Left out, the file keeps the name the server gives it. */
  fileName?: string;
  label: string;
  /**
   * Gets the file in place of the browser, because the server may refuse one for a while: the page can then say why.
   * It reports its own failure. A click that opens the link elsewhere stays the browser's.
   */
  onFetch: (href: string) => Promise<void>;
  "aria-label"?: string;
}) {
  const { isFetching, click } = useFetchOnClick(href, onFetch);
  // Astryx's Button types only a button's attributes; with an `href` it renders an anchor and passes `download` to it.
  const file: object = { download: fileName ?? true };
  return <Button variant="secondary" label={label} aria-label={ariaLabel} href={href} isLoading={isFetching} onClick={click} {...file} />;
}

/** Terms to accept before the documents open: the text on the soft surface, then the fields that sign it at a form's width. */
export function PublicAgreement({ text, children, onSubmit }: {
  text: ReactNode;
  children: ReactNode;
  onSubmit: (form: HTMLFormElement) => void;
}) {
  return (
    <>
      <div className="oc-portal-terms">{text}</div>
      <form
        noValidate
        className="oc-portal-sign"
        onSubmit={(event) => { event.preventDefault(); onSubmit(event.currentTarget); }}
      >
        {children}
      </form>
    </>
  );
}

/** The subprocessors: short rows, two or three to a line where there is room. */
export function PublicVendorList({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-vendors" aria-label={ariaLabel}>{children}</ul>;
}

/** One subprocessor: its mark, its name over what it does with the data, and its status at the end of the row. */
export function PublicVendor({ mark, name, role, status }: { mark: ReactNode; name: ReactNode; role: ReactNode; status: ReactNode }) {
  return (
    <li className="oc-portal-vendor">
      <span className="oc-portal-vendor-mark">{mark}</span>
      <span className="oc-portal-vendor-text">
        <Text weight="medium">{name}</Text>
        <Text type="supporting" color="secondary">{role}</Text>
      </span>
      <span className="oc-portal-vendor-status">{status}</span>
    </li>
  );
}

/** The organisation's own links: tiles that each open an outside page. */
export function PublicLinkGrid({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-links" aria-label={ariaLabel}>{children}</ul>;
}

export function PublicLinkTile({ href, icon, children }: { href: string; icon: ReactNode; children: ReactNode }) {
  return (
    <li>
      <a className="oc-portal-link" href={href} target="_blank" rel="noopener noreferrer">
        <span className="oc-portal-link-label">{children}</span>
        <span className="oc-portal-link-icon" aria-hidden="true">{icon}</span>
      </a>
    </li>
  );
}
