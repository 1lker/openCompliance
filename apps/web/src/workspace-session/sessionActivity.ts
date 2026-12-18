import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { isRecord } from "../shared/decoders";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { formatTime } from "../ui/format";

/** When the session ends without use, and when it ends however much it is used (epoch milliseconds). */
export type SessionLifetime = { expiresAt: number; signInAgainAt: number };

/** How often a reader who is there is reported; far below the shortest idle limit a workspace may choose (15 minutes). */
const REPORT_EVERY_MS = 5 * 60_000;
/** How long before the end the reader is told. */
const WARN_BEFORE_MS = 5 * 60_000;
const TICK_MS = 20_000;

function decode(value: unknown): SessionLifetime | undefined {
  if (!isRecord(value) || typeof value.expiresAt !== "string" || typeof value.signInAgainAt !== "string") return undefined;
  const expiresAt = Date.parse(value.expiresAt);
  const signInAgainAt = Date.parse(value.signInAgainAt);
  return Number.isNaN(expiresAt) || Number.isNaN(signInAgainAt) ? undefined : { expiresAt, signInAgainAt };
}

/**
 * Tells the server the reader is there, which moves the end of the session. Answers nothing when the server did
 * not extend it (no session, a read-only example, an older server): the session monitor reports a session that ended.
 */
export async function reportSessionActivity(signal?: AbortSignal): Promise<SessionLifetime | undefined> {
  const response = await fetch("/api/session/activity", {
    method: "POST",
    cache: "no-store",
    signal: withRequestTimeout(signal, SESSION_TIMEOUT_MS),
  });
  if (!response.ok) return undefined;
  return decode(await response.json().catch(() => undefined));
}

/**
 * Keeps the session of a reader who is there, and says so before it ends. The server ends a session after the
 * workspace's time without use, so the screen's own background reads never count: only a press, a key or a scroll
 * does, reported at most every five minutes. Five minutes before the end a toast names the time; while the idle
 * limit is the nearer one it offers to stay signed in, and any press, key or scroll does the same.
 */
export function useSessionActivity(enabled: boolean) {
  const toast = useActionToast();
  const { t } = useTranslation("shell-home");
  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    let lifetime: SessionLifetime | undefined;
    let lastInput = Date.now();
    let lastReport = 0;
    let reporting = false;
    let dismissWarning: (() => void) | undefined;
    let warnedFor = 0;

    const clearWarning = () => {
      dismissWarning?.();
      dismissWarning = undefined;
      warnedFor = 0;
    };
    const report = async () => {
      if (reporting || controller.signal.aborted) return;
      reporting = true;
      const askedAt = Date.now();
      try {
        const next = await reportSessionActivity(controller.signal);
        if (next) {
          lifetime = next;
          lastReport = askedAt;
        }
      } catch {
        // A failed report changes nothing: the next one follows the next press, key or scroll.
      } finally {
        reporting = false;
      }
      if (!controller.signal.aborted) check();
    };
    const check = () => {
      if (!lifetime) return;
      const remaining = lifetime.expiresAt - Date.now();
      if (remaining > WARN_BEFORE_MS || remaining <= 0) {
        clearWarning();
        return;
      }
      if (warnedFor === lifetime.expiresAt) return;
      clearWarning();
      warnedFor = lifetime.expiresAt;
      const time = formatTime(new Date(lifetime.expiresAt).toISOString());
      // At the longest session nothing extends it; before that, staying is one press.
      dismissWarning = lifetime.expiresAt >= lifetime.signInAgainAt
        ? toast.lasting("session-ending", t("session.signInAgain", { time }))
        : toast.lasting("session-ending", t("session.ending", { time }), { label: t("session.stay"), run: () => void report() });
    };
    const onInput = () => {
      lastInput = Date.now();
      // Someone who comes back just before the end stays signed in without pressing the toast.
      if (lifetime && lifetime.expiresAt < lifetime.signInAgainAt && lifetime.expiresAt - lastInput <= WARN_BEFORE_MS) void report();
    };
    const tick = () => {
      if (lastInput > lastReport && Date.now() - lastReport >= REPORT_EVERY_MS) void report();
      else check();
    };

    const events = ["pointerdown", "keydown", "wheel", "touchstart"] as const;
    for (const name of events) window.addEventListener(name, onInput, { capture: true, passive: true });
    const interval = window.setInterval(tick, TICK_MS);
    void report();
    return () => {
      controller.abort();
      window.clearInterval(interval);
      for (const name of events) window.removeEventListener(name, onInput, { capture: true });
      clearWarning();
    };
  }, [enabled, toast, t]);
}
