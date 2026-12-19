import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ProductGlyph, WorkspaceBrandMark, WorkspaceLogoMark } from "./BrandMark";
import { InsidePageContext } from "./PageContext";
import "../ui.css";
import "./public-portal.css";

/**
 * The first Tab stop of a page with no app shell: a link that moves focus past the top bar to the page's main region
 * (WCAG 2.4.1). It stays off screen until it has keyboard focus. The workspace's own comes from Astryx's `AppShell`.
 */
function SkipToContent({ targetId, label }: { targetId: string; label: string }) {
  return (
    <a
      className="oc-skip-link"
      href={`#${targetId}`}
      // A fragment alone does not move focus in every browser, so focus the region itself.
      onClick={() => document.getElementById(targetId)?.focus()}
    >
      {label}
    </a>
  );
}

const SIGN_IN_MAIN_ID = "oc-sign-in-main";
const PORTAL_MAIN_ID = "oc-portal-main";

/**
 * Minimal full-height canvas frame used while the initial `/api/session` check is in flight
 * so signed-in full loads do not flash the public sign-in banner or Appearance menu.
 */
export function EntryPendingFrame({ children }: { children: ReactNode }) {
  return (
    <InsidePageContext.Provider value={true}>
      <Layout
        height="fill"
        contentWidth={640}
        content={(
          <LayoutContent role="main" padding={6}>
            <VStack gap={6} className="oc-sign-in-content">
              {children}
            </VStack>
          </LayoutContent>
        )}
      />
    </InsidePageContext.Provider>
  );
}

/**
 * Standalone sign-in and session-check frame (LAYOUT-SPEC §2 form column capped at 640 px,
 * with a minimal top bar holding the product name and appearance menu).
 *
 * Preview: from 1024 px the frame is split, a quiet brand panel on the start side (the mark, one line on what Open
 * Compliance is, on a faint grid) and the unchanged form column beside it; the top bar then drops its product name,
 * which the panel carries. Narrower, the top bar carries that one line under the product name.
 */
export function SignInFrame({
  appearanceMenu,
  children,
}: {
  appearanceMenu?: ReactNode;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <InsidePageContext.Provider value={true}>
      <div className="oc-sign-in-split">
        <SkipToContent targetId={SIGN_IN_MAIN_ID} label={t("brand.skipToContent")} />
        <aside className="oc-sign-in-brand" aria-label={t("brand.about")}>
          <HStack gap={2} vAlign="center" className="oc-sign-in-brand-name">
            <WorkspaceBrandMark />
            <Text weight="semibold">Open Compliance</Text>
          </HStack>
          <VStack gap={2} className="oc-sign-in-brand-copy">
            <Text as="p" type="large">{t("brand.tagline")}</Text>
            <Text as="p" color="secondary" className="oc-sign-in-brand-detail">
              {t("brand.detail")}
            </Text>
          </VStack>
          <Text type="supporting" color="secondary" className="oc-sign-in-brand-foot">{t("brand.footer")}</Text>
        </aside>
        <div className="oc-sign-in-main">
          <Layout
            height="fill"
            contentWidth={640}
            header={(
              <LayoutHeader role="banner" hasDivider padding={6}>
                <VStack gap={1}>
                  <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                    <HStack gap={2} vAlign="center" className="oc-sign-in-header-brand">
                      <WorkspaceBrandMark />
                      <Text weight="semibold">Open Compliance</Text>
                    </HStack>
                    {appearanceMenu}
                  </HStack>
                  <Text as="p" color="secondary" className="oc-sign-in-header-line">{t("brand.tagline")}</Text>
                </VStack>
              </LayoutHeader>
            )}
            content={(
              <LayoutContent role="main" padding={6} id={SIGN_IN_MAIN_ID} tabIndex={-1}>
                <VStack gap={6} className="oc-sign-in-content">
                  {children}
                </VStack>
              </LayoutContent>
            )}
          />
        </div>
      </div>
    </InsidePageContext.Provider>
  );
}

/** One section the top bar links to, by the fragment of its heading. */
export type PublicNavItem = { href: string; label: string };

/**
 * The top bar's start. With the organisation's logo: the logo, then the tagline. Without one, and when the image
 * cannot be read: a tile with the first letter of the organisation's name, then the name over the tagline. A page with
 * no organisation yet (loading, not found) shows the product name.
 */
function PublicBrand({ logo, name, tagline }: { logo?: { src: string; name: string }; name?: string; tagline?: string }) {
  const [failed, setFailed] = useState<string>();
  if (logo && failed !== logo.src) {
    return (
      <div className="oc-portal-brand">
        <img className="oc-public-logo" src={logo.src} alt={logo.name} onError={() => setFailed(logo.src)} />
        {tagline && <Text type="supporting" color="secondary" className="oc-portal-brand-tagline">{tagline}</Text>}
      </div>
    );
  }
  if (!name) return <Text weight="semibold">Open Compliance</Text>;
  const letter = Array.from(name.trim())[0]?.toLocaleUpperCase() ?? "";
  return (
    <div className="oc-portal-brand">
      <span className="oc-brand-mark oc-portal-monogram" aria-hidden="true">{letter}</span>
      <span className="oc-portal-brand-text">
        <Text weight="semibold" maxLines={1}><bdi>{name}</bdi></Text>
        {tagline && <Text type="supporting" color="secondary" maxLines={1}>{tagline}</Text>}
      </span>
    </div>
  );
}

/**
 * Standalone frame for the anonymous public Trust Center page (LAYOUT-SPEC §2 mixed-content column at 960 px), with
 * zero internal workspace chrome. Top to bottom: a top bar that stays at the top of the window (the organisation, links
 * to the page's sections, the visitor's language and theme); an intro band on the surface (the page title with its
 * actions, the organisation's own summary, how to reach it); the sections on the page's ground; a quiet footer.
 * Below 64rem the section links take their own line under the bar and scroll sideways, so a phone keeps the bar short.
 */
export function PublicTrustCenterFrame({
  documentBrand,
  logo,
  name,
  tagline,
  nav,
  navLabel,
  languageMenu,
  appearanceMenu,
  pageHeader,
  intro,
  notice,
  footer,
  children,
}: {
  /** A standalone document shows both the small workspace mark and the issuing name. */
  documentBrand?: { name: string; icon?: string };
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
  /** Optional page title header, the first thing in the intro band. */
  pageHeader?: ReactNode;
  /** What stands under the title in the intro band: the organisation's summary and how to reach it. */
  intro?: ReactNode;
  /** Optional status or error banner rendered above the sections. */
  notice?: ReactNode;
  footer?: ReactNode;
  children?: ReactNode;
}) {
  const hasSections = Children.toArray(children).length > 0;
  const { t } = useTranslation("trust-visitor");
  return (
    <InsidePageContext.Provider value={true}>
      <div className="oc-portal" data-document={documentBrand ? "true" : undefined}>
        <SkipToContent targetId={PORTAL_MAIN_ID} label={t("nav.skipToContent")} />
        <header role="banner" className="oc-portal-bar">
          <div className="oc-portal-bar-inner">
            {documentBrand ? (
              <div className="oc-portal-brand">
                <WorkspaceLogoMark src={documentBrand.icon} />
                <Text weight="medium" maxLines={1}><bdi>{documentBrand.name}</bdi></Text>
              </div>
            ) : <PublicBrand logo={logo} name={name} tagline={tagline} />}
            {nav && nav.length > 0 && (
              <nav className="oc-portal-nav" aria-label={navLabel}>
                {nav.map((item) => (
                  <a key={item.href} href={item.href} className="oc-portal-nav-link">{item.label}</a>
                ))}
              </nav>
            )}
            <div className="oc-portal-controls">
              {languageMenu}
              {appearanceMenu}
            </div>
          </div>
        </header>
        <main role="main" className="oc-portal-main" id={PORTAL_MAIN_ID} tabIndex={-1}>
          {(pageHeader || intro) && (
            <div className="oc-portal-intro">
              <div className="oc-portal-column">
                <VStack gap={4}>
                  {pageHeader}
                  {intro}
                </VStack>
              </div>
            </div>
          )}
          {(notice || hasSections) && (
            <div className="oc-portal-body">
              <div className="oc-portal-column">
                <VStack gap={6}>
                  {notice}
                  {hasSections && <div className="oc-portal-sections">{children}</div>}
                </VStack>
              </div>
            </div>
          )}
        </main>
        {footer && <footer className="oc-portal-foot"><ProductGlyph size={16} />{footer}</footer>}
      </div>
    </InsidePageContext.Provider>
  );
}

/** A reading column followed by a single field and its submit action. */
export function PublicDocument({ title, facts, children, consent, error, field, action, onSubmit }: {
  title: ReactNode;
  facts: ReactNode;
  consent: string;
  error?: ReactNode;
  children: ReactNode;
  field: ReactNode;
  action: ReactNode;
  onSubmit: () => void;
}) {
  return (
    <article className="oc-public-document">
      <VStack gap={2}>{title}{facts}</VStack>
      <section className="oc-document-reading">{children}</section>
      {error}
      <form className="oc-document-form" onSubmit={(event) => { event.preventDefault(); onSubmit(); }}>
        {field}
        <Text color="secondary">{consent}</Text>
        {action}
      </form>
    </article>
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

/** A section's content in one hairline frame on the surface: a list of rows, a table, a timeline. */
export function PublicPanel({ children }: { children?: ReactNode }) {
  return <div className="oc-portal-panel">{children}</div>;
}

/** The framework tiles: as many to a row as fit, two to a row on a phone. */
export function PublicTileGrid({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-tiles" aria-label={ariaLabel}>{children}</ul>;
}

/**
 * One framework: its emblem on a quiet band, then its name, the status the organisation states and the published
 * document that proves it.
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
        <Text weight="medium">{name}</Text>
        {status && <div className="oc-portal-tile-status">{status}</div>}
        {proof && <Text type="supporting" color="secondary" className="oc-portal-tile-proof">{proof}</Text>}
      </div>
    </li>
  );
}

/** The security commitments: as many cards to a row as fit, one to a row on a phone. */
export function PublicCardGrid({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-cards" aria-label={ariaLabel}>{children}</ul>;
}

/**
 * One statement the organisation makes about itself: an icon tile, an optional small label saying what it is about,
 * a title and a few lines under it.
 */
export function PublicCard({ icon, label, title, children }: {
  icon: ReactNode;
  label?: ReactNode;
  title: ReactNode;
  children?: ReactNode;
}) {
  return (
    <li className="oc-portal-card">
      <span className="oc-portal-row-icon" aria-hidden="true">{icon}</span>
      <span className="oc-portal-card-title">
        {label && <Text type="supporting" color="secondary">{label}</Text>}
        <Text weight="medium">{title}</Text>
      </span>
      {children}
    </li>
  );
}

/** Cards that belong together under one heading, as the reference portal groups its security commitments. */
export function PublicCardGroup({ title, children }: { title?: ReactNode; children?: ReactNode }) {
  return (
    <div className="oc-portal-card-group">
      {title && <Text as="h3" weight="medium" className="oc-portal-card-group-title">{title}</Text>}
      {children}
    </div>
  );
}

/** The rows of a document list: a list with a hairline between rows, inside a `PublicPanel`. */
export function PublicRows({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <ul className="oc-portal-rows" aria-label={ariaLabel}>{children}</ul>;
}

/**
 * One published document: an icon tile that says whether it opens at once or on request, what it is, and its one
 * action at the end. On a phone the action takes its own line under the text.
 */
export function PublicDocumentRow({ icon, children, action }: { icon: ReactNode; children: ReactNode; action?: ReactNode }) {
  return (
    <li className="oc-portal-row">
      <span className="oc-portal-row-icon" aria-hidden="true">{icon}</span>
      <div className="oc-portal-row-text">{children}</div>
      {action && <div className="oc-portal-row-action">{action}</div>}
    </li>
  );
}
