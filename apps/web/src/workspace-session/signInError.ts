import { i18n } from "../i18n";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";

const IMF_FIXDATE = /^[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT$/;
const RFC_850_DATE = /^[A-Za-z]+, \d{2}-[A-Za-z]{3}-\d{2} \d{2}:\d{2}:\d{2} GMT$/;
const ASCTIME_DATE = /^[A-Za-z]{3} [A-Za-z]{3} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}$/;

/** Builds the `ApiError` raised when `POST /api/session` answers `429 Too Many Requests`. */
export function createSignInThrottledError(
  retryAfter: string | null,
  responseDate: string | null = null,
): ApiError {
  return new ApiError(429, "rate_limited", { retryAfter, responseDate });
}

export type SignInErrorNotice = {
  kind: "throttled" | "error";
  title: string;
};

function parseHttpDateMs(raw: string): number | null {
  const trimmed = raw.trim();
  if (IMF_FIXDATE.test(trimmed) || RFC_850_DATE.test(trimmed)) {
    const parsed = Date.parse(trimmed);
    return Number.isFinite(parsed) ? parsed : null;
  }
  if (ASCTIME_DATE.test(trimmed)) {
    const parsed = Date.parse(`${trimmed} GMT`);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

/**
 * Parses an RFC 9110 `Retry-After` header value (integer delay-seconds or HTTP-date) into
 * a positive safe integer wait in seconds, or `null` when missing, zero, past, or invalid.
 */
export function parseRetryAfterSeconds(
  raw: string | null | undefined,
  nowMs: number = Date.now(),
  responseDate?: string | null,
): number | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) && seconds > 0 ? seconds : null;
  }
  const targetMs = parseHttpDateMs(trimmed);
  if (targetMs === null) return null;
  const referenceMs = (typeof responseDate === "string" ? parseHttpDateMs(responseDate) : null) ?? nowMs;
  const deltaMs = targetMs - referenceMs;
  if (!Number.isFinite(deltaMs) || deltaMs <= 0) return null;
  const seconds = Math.ceil(deltaMs / 1000);
  return Number.isSafeInteger(seconds) && seconds > 0 ? seconds : null;
}

function unit(count: number, unit: string): string {
  return new Intl.NumberFormat(i18n.language, {
    style: "unit", unit, unitDisplay: "long", useGrouping: false,
  }).format(count);
}

/**
 * Formats a positive wait duration in seconds into the active language without raw timestamps.
 * Rounds up to whole minutes (or whole hours past a day) so a person is never told to try
 * again before the server's throttle window ends.
 */
export function formatRetryWait(seconds: number): string | null {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return null;
  if (seconds < 60) {
    return unit(seconds, "second");
  }
  const totalMinutes = Math.ceil(seconds / 60);
  if (totalMinutes < 60) {
    return unit(totalMinutes, "minute");
  }
  if (totalMinutes < 24 * 60) {
    const hours = Math.floor(totalMinutes / 60);
    const minutes = totalMinutes % 60;
    return minutes === 0
      ? unit(hours, "hour")
      : i18n.t("signIn.pair", { first: unit(hours, "hour"), second: unit(minutes, "minute") });
  }
  const totalHours = Math.ceil(seconds / 3600);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  return hours === 0
    ? unit(days, "day")
    : i18n.t("signIn.pair", { first: unit(days, "day"), second: unit(hours, "hour") });
}

function throttleHeadersFromPayload(payload: unknown): { retryAfter: string | null; responseDate: string | null } {
  if (!isRecord(payload)) return { retryAfter: null, responseDate: null };
  return {
    retryAfter: typeof payload.retryAfter === "string" ? payload.retryAfter : null,
    responseDate: typeof payload.responseDate === "string" ? payload.responseDate : null,
  };
}

/** User-facing banner content for a failed access-code sign-in attempt. */
export function signInErrorNotice(failure: unknown, nowMs: number = Date.now()): SignInErrorNotice {
  if (failure instanceof ApiError && failure.status === 429) {
    const { retryAfter, responseDate } = throttleHeadersFromPayload(failure.payload);
    const seconds = parseRetryAfterSeconds(retryAfter, nowMs, responseDate);
    const wait = seconds !== null ? formatRetryWait(seconds) : null;
    return {
      kind: "throttled",
      title: wait ? i18n.t("signIn.wait", { wait }) : i18n.t("signIn.later"),
    };
  }
  if (failure instanceof ApiError && failure.status === 401) {
    return {
      kind: "error",
      title: i18n.t("signIn.invalid"),
    };
  }
  return {
    kind: "error",
    title: i18n.t("signIn.failed"),
  };
}
