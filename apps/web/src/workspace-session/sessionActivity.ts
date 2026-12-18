import { useEffect, useRef } from "react";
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

async function lifetimeFrom(method: "GET" | "POST", signal?: AbortSignal): Promise<SessionLifetime | undefined> {
  const response = await fetch("/api/session/activity", {
    method,
    cache: "no-store",
    signal: withRequestTimeout(signal, SESSION_TIMEOUT_MS),
  });
  if (!response.ok) return undefined;
  return decode(await response.json().catch(() => undefined));
}

/**
 * Tells the server the reader is there, which moves the end of the session. Answers nothing when the server did
 * not extend it (no session, an older server): the session monitor reports a session that ended.
 */
export function reportSessionActivity(signal?: AbortSignal): Promise<SessionLifetime | undefined> {
  return lifetimeFrom("POST", signal);
}

/** Reads when the session ends without moving that end: another tab or a changed limit may have moved it. */
export function readSessionLifetime(signal?: AbortSignal): Promise<SessionLifetime | undefined> {
  return lifetimeFrom("GET", signal);
}

/**
 * Keeps the session of a reader who is there, and says so before it ends. The server ends a session after the
 * workspace's time without use, so nothing the page does by itself counts: opening it, its background reads and
 * a change of language only read the end. Only a press, a key or a scroll is reported, at most every five
 * minutes. Five minutes before the end a toast names the time, after the end was read again (another tab may have
 * kept the session); while the idle limit is the nearer one it offers to stay signed in, and any press, key or
 * scroll does the same. `sessionKey` names the session, so a new one starts from its own end.
 */
export function useSessionActivity(enabled: boolean, sessionKey: string | undefined) {
  const toast = useActionToast();
  const { t } = useTranslation("shell-home");
  // The newest toast and translator, so a change of language does not start the watch again.
  const said = useRef({ toast, t });
  useEffect(() => {
    said.current = { toast, t };
  }, [toast, t]);
  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    let lifetime: SessionLifetime | undefined;
    let lastInput = 0;
    let lastAttempt = 0;
    let asking = false;
    let dismissWarning: (() => void) | undefined;
    let warnedFor = 0;

    const clearWarning = () => {
      dismissWarning?.();
      dismissWarning = undefined;
      warnedFor = 0;
    };
    /** Reports use (`POST`) or only reads the end (`GET`), then says what the fresh end calls for. */
    const ask = async (method: "GET" | "POST") => {
      if (asking || controller.signal.aborted) return;
      asking = true;
      // A report that failed is not sent again on the next tick: the next one waits for a new press, key or scroll.
      if (method === "POST") lastAttempt = Date.now();
      try {
        const next = await lifetimeFrom(method, controller.signal);
        if (next) lifetime = next;
      } catch {
        // Nothing changes: the session monitor says when the session has ended.
      } finally {
        asking = false;
      }
      if (!controller.signal.aborted) check();
    };
    const nearEnd = () => lifetime !== undefined && lifetime.expiresAt - Date.now() <= WARN_BEFORE_MS;
    /** Only called with an end that was just read, or to take the warning down. */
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
      const { toast: show, t: say } = said.current;
      // At the longest session nothing extends it; before that, staying is one press.
      dismissWarning = lifetime.expiresAt >= lifetime.signInAgainAt
        ? show.lasting("session-ending", say("session.signInAgain", { time }))
        : show.lasting("session-ending", say("session.ending", { time }), { label: say("session.stay"), run: () => void ask("POST") });
    };
    const onInput = () => {
      lastInput = Date.now();
      // Someone who comes back just before the end stays signed in without pressing the toast.
      if (lifetime && lifetime.expiresAt < lifetime.signInAgainAt && nearEnd()) void ask("POST");
    };
    const tick = () => {
      if (lastInput > lastAttempt && Date.now() - lastAttempt >= REPORT_EVERY_MS) void ask("POST");
      // Near the end the end is read again each time, so a tab left beside a busy one neither warns nor keeps a warning.
      else if (nearEnd()) void ask("GET");
      else check();
    };

    const events = ["pointerdown", "keydown", "wheel", "touchstart"] as const;
    for (const name of events) window.addEventListener(name, onInput, { capture: true, passive: true });
    const interval = window.setInterval(tick, TICK_MS);
    void ask("GET");
    return () => {
      controller.abort();
      window.clearInterval(interval);
      for (const name of events) window.removeEventListener(name, onInput, { capture: true });
      clearWarning();
    };
  }, [enabled, sessionKey]);
}
