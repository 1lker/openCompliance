import { HStack } from "@astryxdesign/core/HStack";
import { LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ProductGlyph, WorkspaceBrandMark, WorkspaceLogoMark } from "./BrandMark";
import { MarkEmblem } from "../marks/Mark";
import { Page } from "./Page";
import "../ui.css";
import "./public-portal.css";

/**
 * The first Tab stop of a page with no app shell: a link that moves focus past the top bar to the page's main region
 * (WCAG 2.4.1). It stays off screen until it has keyboard focus. The workspace's own comes from Astryx's `AppShell`.
 */
export function SkipToContent({ targetId, label }: { targetId: string; label: string }) {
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
export const PORTAL_MAIN_ID = "oc-portal-main";

/**
 * Minimal full-height canvas frame used while the initial `/api/session` check is in flight
 * so signed-in full loads do not flash the public sign-in banner or Appearance menu.
 */
export function EntryPendingFrame({ children }: { children: ReactNode }) {
  return <Page type="entry">{children}</Page>;
}

/** Sources and frameworks the sign-in panel draws under its sentence: the ones that sentence speaks of. */
const SIGN_IN_SOURCES = ["github", "aws", "google_workspace", "okta", "slack"] as const;
const SIGN_IN_FRAMEWORKS = ["aicpa-soc2-security", "iso-iec-27001", "eu-gdpr"] as const;

/**
 * Where the picture's lines meet its tiles, in percent of the way from the first source's centre to the last one's: the
 * five sources stand at equal steps, the product under the middle one, the three frameworks under the inner three.
 */
const PICTURE_CENTRE = 50;
const PICTURE_LINES_HEIGHT = 100;
const SOURCE_CENTRES = [0, 25, 50, 75, 100] as const;
const FRAMEWORK_CENTRES = [25, 50, 75] as const;

/** Stretches to the picture's width; the stroke keeps its own (`vector-effect` in ui.css). */
function PictureLines({ paths }: { paths: readonly string[] }) {
  return (
    <svg className="oc-sign-in-lines" viewBox={`0 0 100 ${PICTURE_LINES_HEIGHT}`}
      preserveAspectRatio="none" fill="none">
      {paths.map((d) => <path key={d} d={d} />)}
    </svg>
  );
}

/** A line from one tile's centre to another's that leaves and arrives straight down. */
function pictureLine(from: number, to: number) {
  const middle = PICTURE_LINES_HEIGHT / 2;
  return `M${from} 0C${from} ${middle} ${to} ${middle} ${to} ${PICTURE_LINES_HEIGHT}`;
}

/**
 * The panel's one picture: connected systems lead into the product, and the product to the frameworks. The words
 * under it say the same, so it is hidden from assistive technology.
 */
function SourcesToFrameworks() {
  return (
    <div className="oc-sign-in-picture" aria-hidden="true">
      <div className="oc-sign-in-marks">
        {SIGN_IN_SOURCES.map((id) => <MarkEmblem key={id} kind="connector" id={id} lazy />)}
      </div>
      <PictureLines paths={SOURCE_CENTRES.map((x) => pictureLine(x, PICTURE_CENTRE))} />
      <span className="oc-mark-emblem oc-sign-in-product"><ProductGlyph size={32} /></span>
      <PictureLines paths={FRAMEWORK_CENTRES.map((x) => pictureLine(PICTURE_CENTRE, x))} />
      <div className="oc-sign-in-marks oc-sign-in-frameworks">
        {SIGN_IN_FRAMEWORKS.map((id) => <MarkEmblem key={id} kind="framework" id={id} lazy />)}
      </div>
    </div>
  );
}

/**
 * Standalone frame of every page before the app: sign-in, first setup, sign-up, unsubscribe and the session check. One
 * narrow column holds the title, the fields and full-width buttons. From 1024 px it stands in the middle of the window
 * beside a soft panel that says what Open Compliance is; narrower, the top bar carries the panel's one line.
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
    <div className="oc-sign-in-split">
      <SkipToContent targetId={SIGN_IN_MAIN_ID} label={t("brand.skipToContent")} />
      <aside className="oc-sign-in-brand" aria-label={t("brand.about")}>
        <HStack gap={2} vAlign="center">
          <WorkspaceBrandMark />
          <Text weight="semibold">Open Compliance</Text>
        </HStack>
        <div className="oc-sign-in-brand-body">
          <SourcesToFrameworks />
          <VStack gap={3}>
            <Text as="p" className="oc-sign-in-tagline">{t("brand.tagline")}</Text>
            <Text as="p" color="secondary" className="oc-sign-in-detail">{t("brand.detail")}</Text>
          </VStack>
        </div>
        <Text type="supporting" color="secondary">{t("brand.footer")}</Text>
      </aside>
      <div className="oc-sign-in-main">
        <Page
          type="entry"
          id={SIGN_IN_MAIN_ID}
          banner={(
            <LayoutHeader role="banner" padding={6}>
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
        >
          {children}
        </Page>
      </div>
    </div>
  );
}

/**
 * The top bar's start. With the organisation's logo: the logo, then the tagline. Without one, and when the image
 * cannot be read: a tile with the first letter of the organisation's name, then the name over the tagline. A page with
 * no organisation yet (loading, not found) shows the product name.
 */
export function PublicBrand({ logo, name, tagline }: { logo?: { src: string; name: string }; name?: string; tagline?: string }) {
  const [failed, setFailed] = useState<string>();
  if (logo && failed !== logo.src) {
    return (
      <div className="oc-portal-brand">
        <img className="oc-public-logo" src={logo.src} alt={logo.name} onError={() => setFailed(logo.src)} />
        {tagline && <Text type="supporting" color="secondary" className="oc-portal-brand-tagline">{tagline}</Text>}
      </div>
    );
  }
  if (!name) return <div className="oc-portal-brand"><Text weight="semibold">Open Compliance</Text></div>;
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

/** Whether the page has moved under the top bar, which then shows the line that parts the two. */
export function usePageScrolled() {
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const read = () => setScrolled(window.scrollY > 0);
    read();
    window.addEventListener("scroll", read, { passive: true });
    return () => window.removeEventListener("scroll", read);
  }, []);
  return scrolled;
}

/**
 * Standalone frame for the anonymous public Trust Center page (standard column), with
 * zero internal workspace chrome. Top to bottom: a top bar that stays at the top of the window (the organisation, links
 * to the page's sections, the visitor's language and theme); the introduction (the page title with its
 * actions, the organisation's own summary, how to reach it); the sections; a quiet footer.
 * Below 64rem the section links take their own line under the bar and scroll sideways, so a phone keeps the bar short.
 */
export function PublicTrustCenterFrame({
  documentBrand,
  logo,
  name,
  tagline,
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
  const scrolled = usePageScrolled();
  return (
    <Page type="portal">
      <SkipToContent targetId={PORTAL_MAIN_ID} label={t("nav.skipToContent")} />
      <header role="banner" className="oc-portal-bar" data-scrolled={scrolled || undefined}>
        <div className="oc-portal-bar-inner">
          {documentBrand ? (
            <div className="oc-portal-brand">
              <WorkspaceLogoMark src={documentBrand.icon} />
              <Text weight="medium" maxLines={1}><bdi>{documentBrand.name}</bdi></Text>
            </div>
          ) : <PublicBrand logo={logo} name={name} tagline={tagline} />}
          <div className="oc-portal-controls">
            {languageMenu}
            {appearanceMenu}
          </div>
        </div>
      </header>
      <main role="main" className="oc-portal-main" data-document={documentBrand ? "true" : undefined} id={PORTAL_MAIN_ID} tabIndex={-1}>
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
    </Page>
  );
}

/** A reading column followed by a single field and its submit action. */
export function PublicDocument({ title, facts, textControl, children, consent, error, field, action, onSubmit }: {
  title: ReactNode;
  facts: ReactNode;
  /** Changes what the reading column shows, such as its language: above the column, in line with the title. */
  textControl?: ReactNode;
  consent: string;
  error?: ReactNode;
  children: ReactNode;
  field: ReactNode;
  action: ReactNode;
  onSubmit: (form: HTMLFormElement) => void;
}) {
  return (
    <article className="oc-public-document">
      {(title || facts) && <VStack gap={2}>{title}{facts}</VStack>}
      {textControl}
      <section className="oc-document-reading">{children}</section>
      {error}
      <form className="oc-document-form" onSubmit={(event) => { event.preventDefault(); onSubmit(event.currentTarget); }}>
        {field}
        <Text color="secondary">{consent}</Text>
        {action}
      </form>
    </article>
  );
}
