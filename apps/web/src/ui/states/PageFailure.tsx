import { i18n } from "../../i18n";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../DateText";
import { parseInstant } from "../format";
import { Actions } from "../layout/Actions";
import { Notice } from "./Notice";

const t = i18n.getFixedT(null, "shell-home");

export type PageFailureKind = "denied" | "refresh" | "load";

export type PageFailureProps = {
  /**
   * - `"denied"`: viewer lacks access (`status="warning"`, names who grants access, optional action). Being replaced by
   *   `EmptyState variant="no-permission"`; the call sites that have not moved yet still use it.
   * - `"refresh"`: previous data remains visible below while reload failed (`status="warning"`, shows `loadedAt` + `Retry`).
   * - `"load"`: initial load failed and nothing is on screen (`status="error"`, shows `Retry`).
   */
  kind: PageFailureKind;
  /** Short plain-language heading or banner title (no trailing period; normalized by `PageFailure`). */
  title: string;
  /** Optional supporting copy; when omitted on `denied`, defaults to `Ask ${grantedBy} for access.` */
  description?: ReactNode;
  /** For `kind="denied"`: who can grant access (default: `"an administrator of this workspace"`). */
  grantedBy?: string;
  /** For `kind="refresh"`: when the visible data was loaded (ISO string, epoch ms, or Date). */
  loadedAt?: string | number | Date;
  /** Retry handler for `load` or `refresh`. Always renders `<Button label="Retry" variant="secondary" />`. */
  onRetry?: () => void;
  /** Loading state on the `Retry` button while retrying. */
  isRetrying?: boolean;
  /** Optional custom end-content action (e.g. `Recheck access` button on `denied`). */
  action?: ReactNode;
  /**
   * Optional heading level of the notice's title in the page outline (`2` for page-level failure/denied states that
   * need an `<h2>`, `3` inside a region/drawer). The title keeps the notice's own size either way. When omitted, the
   * title is plain text, so compact refresh notices in `Page`'s `notice` slot carry no heading.
   */
  headingLevel?: 2 | 3;
  /** Optional semantic ARIA heading level when `headingLevel` is set inside a nested outline. */
  accessibilityLevel?: 2 | 3 | 4;
  /**
   * Live-region announcement level mapped internally onto the `Notice` it renders.
   * Named `announcement` (NOT `role`) so callers outside `src/ui/**` satisfy `eslint.config.js`
   * which restricts `role="alert"` strictly to `<Banner>`.
   * Defaults: `"alert"` for `"denied"` and `"load"`; `"status"` for `"refresh"`.
   */
  announcement?: "alert" | "status";
};

function normalizeLoadedAt(value: string | number | Date | undefined): string | null {
  if (value === undefined) return null;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const parsed = parseInstant(trimmed);
    if (!parsed || !Number.isFinite(parsed.getTime()) || parsed.getTime() <= 0) return null;
    return trimmed;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value <= 0) return null;
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return null;
    const iso = date.toISOString();
    return parseInstant(iso) ? iso : null;
  }
  if (!(value instanceof Date)) return null;
  const time = value.getTime();
  if (!Number.isFinite(time) || time <= 0) return null;
  const iso = value.toISOString();
  return parseInstant(iso) ? iso : null;
}

/**
 * PageFailure titles are short headings and omit a trailing period (matching the majority of call
 * sites). Strip a single trailing period on single-sentence titles while leaving ellipses (`...`)
 * and multi-sentence strings intact so callers never render a half-punctuated title.
 */
function normalizePageFailureTitle(title: string): string {
  const trimmed = title.trim();
  if (!trimmed.endsWith(".") || trimmed.endsWith("..")) return trimmed;
  const withoutTrailing = trimmed.slice(0, -1);
  if (/[.!?]\s/.test(withoutTrailing)) return trimmed;
  return withoutTrailing;
}

/**
 * Shared lasting-condition failure banner (DESIGN.md §4.5 & §5.1):
 * - `"denied"`: warning banner naming who grants access (replaces "unavailable" empty states).
 * - `"refresh"`: warning banner keeping visible data with its load time and `Retry`.
 * - `"load"`: error banner with `Retry` when initial data could not be loaded.
 * Always non-collapsible and non-dismissable.
 */
export function PageFailure({
  kind,
  title,
  description,
  grantedBy,
  loadedAt,
  onRetry,
  isRetrying,
  action,
  headingLevel,
  accessibilityLevel,
  announcement,
}: PageFailureProps) {
  const status = kind === "load" ? "error" : "warning";
  const role = announcement ?? (kind === "refresh" ? "status" : "alert");
  const normalizedTitle = normalizePageFailureTitle(title);
  // The title keeps its place in the page outline (h2 for a page, h3 inside a region or drawer) and the notice's own
  // title size and weight, so a failure reads as one sentence and not as a second page heading.
  const outlineLevel = accessibilityLevel ?? headingLevel;
  // Level 4 (a failure inside a drawer region) keeps the notice's title size too, not Astryx's larger heading step.
  const bannerTitle = !headingLevel || outlineLevel === undefined ? normalizedTitle : outlineLevel === 4 ? (
    <h4 className="oc-inherit-heading">{normalizedTitle}</h4>
  ) : (
    <Text as={outlineLevel === 2 ? "h2" : "h3"} type="inherit" color="inherit">{normalizedTitle}</Text>
  );

  const loadedAtIso = kind === "refresh" ? normalizeLoadedAt(loadedAt) : null;
  const loadedAtLine = loadedAtIso !== null ? (
    <>{t("states.showingDataFrom")} <DateText value={loadedAtIso} withTime />.</>
  ) : undefined;

  const hasDescription =
    description !== undefined
    && description !== null
    && description !== false
    && (typeof description !== "string" || description.trim() !== "");

  let bannerDescription: ReactNode;
  if (kind === "denied") {
    bannerDescription = hasDescription
      ? description
      : t("states.ask", { admin: grantedBy ?? t("states.anAdministratorOfThisWorkspace") });
  } else if (kind === "refresh") {
    if (hasDescription && loadedAtLine) {
      bannerDescription = <>{description} {loadedAtLine}</>;
    } else {
      bannerDescription = hasDescription ? description : loadedAtLine;
    }
  } else {
    bannerDescription = hasDescription ? description : undefined;
  }

  const retryButton = onRetry ? (
    <Button label={t("shell.retry")} variant="secondary" isLoading={isRetrying} onClick={onRetry} />
  ) : null;

  const endContent = retryButton && action ? (
    <Actions>
      {retryButton}
      {action}
    </Actions>
  ) : (
    retryButton ?? action ?? undefined
  );

  return (
    <Notice
      status={status}
      announcement={role}
      title={bannerTitle}
      description={bannerDescription}
      action={endContent}
    />
  );
}
