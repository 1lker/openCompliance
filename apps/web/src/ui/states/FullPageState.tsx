import { BackLink } from "../layout/BackLink";
import { i18n } from "../../i18n";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { Identifier } from "../Identifier";
import "../ui.css";

const t = i18n.getFixedT(null, "shell-home");

/**
 * A whole-page state for a page that cannot show anything: an address that matches no
 * page, a first load that failed, a page the reader's role does not include. It takes the place of the page's body,
 * centred in the content area, and keeps OC's quiet voice: a muted mark, one title, at most two short sentences and at
 * most two actions. A failed load also shows the server's request reference, which the server writes to its log, so an
 * administrator can find the failure.
 */
export type FullPageStateKind = "not-found" | "load-failed" | "no-access";

export type FullPageStateProps = {
  kind: FullPageStateKind;
  /** Defaults per kind: `Page not found`, `Could not load this page`, `You do not have access to this page`. */
  title?: string;
  /** One or two short sentences. Defaults per kind. */
  description?: string;
  /** The way forward: the reader's start page. */
  home?: { href: string; label: string };
  /** A record has an explicit parent as well as the history action. */
  parent?: { href: string; label: string };
  /** `load-failed`: reads the page again. */
  onRetry?: () => void;
  isRetrying?: boolean;
  /** `load-failed`: the server's request reference (`x-request-id`), shown short and copyable. */
  reference?: string;
  /** `no-access`: who can grant access. */
  grantedBy?: string;
  /**
   * `no-access`: reads the reader's access again (`Recheck access`), for a page whose scope changed while it was open.
   * Takes the place of `Go back`, so the state still shows at most two actions.
   */
  onRecheck?: () => void;
  /** The title's place in the page outline; 1 when the state is the whole page, 2 under the page's own heading. */
  headingLevel?: 1 | 2;
  /** Announces the state to screen readers as it appears (`role="alert"`), for a state that replaces a page the reader asked for. */
  isAlert?: boolean;
  /**
   * A record that is not there (`RecordNotFound`): the page around it is real, so the mark is the quiet search tile and
   * not the address's `404`.
   */
  isRecord?: boolean;
};

const RECORD_MARK = <span className="oc-full-page-state-glyph"><Icon icon="search" size="md" /></span>;

const MARKS: Record<FullPageStateKind, ReactNode> = {
  "not-found": <span className="oc-full-page-state-code">404</span>,
  "load-failed": <span className="oc-full-page-state-glyph"><Icon icon="oc:notConnected" size="md" /></span>,
  "no-access": <span className="oc-full-page-state-glyph"><Icon icon="oc:locked" size="md" /></span>,
};

function defaults(kind: FullPageStateKind, grantedBy: string | undefined) {
  switch (kind) {
    case "not-found":
      return {
        title: t("loading.pageNotFound"),
        description: t("states.thisAddressDoesNotMatchAny"),
      };
    case "load-failed":
      return {
        title: t("states.couldNotLoadThisPage"),
        description: t("states.nothingWasChangedTryAgain"),
      };
    case "no-access":
      return {
        title: t("states.youDoNotHaveAccessTo"),
        description: t("states.denied", { admin: grantedBy ?? t("states.anAdministratorOfThisWorkspace") }),
      };
  }
}

function goBack() {
  window.history.back();
}

/** Shortens a request ID to the part a person reads out: its first group (`c33189eb`). The copy control copies it whole. */
function shortReference(reference: string) {
  return reference.split("-")[0] ?? reference;
}

export function FullPageState({
  kind,
  title,
  description,
  home,
  parent,
  onRetry,
  isRetrying,
  reference,
  grantedBy,
  onRecheck,
  headingLevel = 1,
  isAlert = false,
  isRecord = false,
}: FullPageStateProps) {
  const fallback = defaults(kind, grantedBy);
  const canGoBack = typeof window !== "undefined" && window.history.length > 1;
  const back = canGoBack ? <BackLink label={t("states.goBack")} variant="secondary" onClick={goBack} /> : null;
  const homeLink = home ? <Button label={home.label} variant={kind === "load-failed" ? "secondary" : "primary"} href={home.href} /> : null;
  const actions = kind === "load-failed" ? (
    <>
      {onRetry && <Button label={t("shell.retry")} variant="primary" isLoading={isRetrying} onClick={onRetry} />}
      {back ?? homeLink}
    </>
  ) : (
    <>
      {kind === "no-access" && onRecheck
        ? <Button label={t("states.recheckAccess")} variant="secondary" onClick={onRecheck} />
        : back}
      {parent ? <BackLink {...parent} variant="primary" /> : homeLink}
    </>
  );
  return (
    <div className="oc-full-page-state" data-kind={kind} role={isAlert ? "alert" : undefined}>
      <VStack gap={3} hAlign="center">
        <EmptyState
          headingLevel={headingLevel}
          icon={isRecord && kind === "not-found" ? RECORD_MARK : MARKS[kind]}
          title={title ?? fallback.title}
          description={description ?? fallback.description}
          actions={actions}
        />
        {kind === "load-failed" && reference && (
          <Text type="supporting" color="secondary">
            <span className="oc-full-page-state-reference">
              {t("states.reference")} <Identifier value={shortReference(reference)} label={t("states.errorReference")} isWhole />
            </span>
          </Text>
        )}
      </VStack>
    </div>
  );
}


/**
 * A record page whose record does not exist (or is not shared with the reader): the shared not-found state inside the
 * record's own page frame, so its title and breadcrumbs stay, with the way back to its list as the primary.
 * A peek or drawer keeps its compact line instead (`EmptyState isCompact headingLevel={3}`).
 */
export function RecordNotFound({ title, description, back }: {
  /** `Risk not found`. */
  title: string;
  /** Defaults to the line that says it may not exist or may not be shared with the reader. */
  description?: string;
  /** The record's list: `{ href, label: "Back to risks" }`. */
  back?: { href: string; label: string };
}) {
  return (
    <FullPageState
      kind="not-found"
      isRecord
      headingLevel={2}
      title={title}
      description={description ?? t("states.itMayNotExistInThis")}
      parent={back}
    />
  );
}

/**
 * A peek or drawer whose record does not exist (or is not shared with the reader): the one compact not-found line every
 * peek shows, start-aligned under the panel's title, with no mark and no action (the panel's close is the way back).
 */
export function PeekNotFound({ title, description }: {
  /** `Control not found`. */
  title: string;
  /** Defaults to the line that says it may not exist or may not be shared with the reader. */
  description?: string;
}) {
  return (
    <EmptyState isCompact headingLevel={3} title={title} description={description ?? t("states.itMayNotExistInThis")} />
  );
}
