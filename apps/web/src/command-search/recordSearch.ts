import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { myWorkQuery } from "../my-work/queries";
import { sessionScopeKey } from "../shared/access";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import type { RecordCommand } from "../ui/CommandMenu";
import { isRoleRestricted } from "../workspace-session/selectors";
import { groupRecent, readRecent, useRecentKey } from "./recent";

/**
 * Record search for the command menu: asks each register the member may open for records matching the
 * typed words, through the same list endpoints and `q` / `search` parameters the registers' own search boxes use, and
 * lists a few of each kind under its register's name. A kind that fails or is refused is left out; the pages and
 * commands still show. Answers are cached per session scope for half a minute, so retyping a word does not ask again.
 */
function useRecordSearch(access: WorkspaceAccess | undefined, recent: ReturnType<typeof useRecentKey>) {
  const queryClient = useQueryClient();
  const { key: recentKey } = recent;
  return useCallback(async (query: string, signal: AbortSignal): Promise<RecordCommand[]> => {
    if (!access || !recentKey) return [];
    const { recordKinds } = await import("./recordKinds");
    const allowed = recordKinds.filter((kind) => !isRoleRestricted(access, kind.view));
    const settled = await Promise.allSettled(allowed.map((kind) => queryClient.fetchQuery({
      queryKey: ["command-search", sessionScopeKey(access), kind.view, query.toLowerCase()],
      queryFn: ({ signal: scopeSignal }) => kind.find(access, query, withRequestTimeout(AbortSignal.any([scopeSignal, signal]))),
      staleTime: STALE_TIME.short,
      retry: false,
    })));
    const records = settled.flatMap((result) => (result.status === "fulfilled" ? result.value : []));
    return groupRecent(recentKey, records);
  }, [access, queryClient, recentKey]);
}

/** The menu opens with what the server answered by then, so its rows never move once they are shown. */
const OPENING_WAIT_MS = 500;

/** After a full load the shell and the page read first; the menu's own reads start once those had this long. */
const WARM_UP_DELAY_MS = 2_000;

const loadOpeningParts = () => import("./openingRecords");

/** The member's own queue, shared with My work, so a change made there counts here. A failed read is no failure of the page. */
const openingWorkQuery = (access: WorkspaceAccess) => ({ ...myWorkQuery(access), meta: { shellBackground: true } });

/**
 * What the command menu lists before anything is typed, above its commands: the work that waits on the member, then the
 * records they opened last. Both are asked for again as the menu opens. When the queue answers too late, the one read
 * before stands in, unless a change has outdated it or the server refused; any other part that fails, is refused or is late is left out.
 */
function useOpeningRecords(access: WorkspaceAccess | undefined, recent: ReturnType<typeof useRecentKey>) {
  const queryClient = useQueryClient();
  const { key: recentKey, openId } = recent;
  const latestAccess = useRef(access);
  latestAccess.current = access;

  // The first opening would wait for the code and the queue. The key names the session's scope: one warm-up for each.
  useEffect(() => {
    if (!recentKey) return;
    const timer = window.setTimeout(() => {
      void loadOpeningParts().catch(() => undefined);
      const member = latestAccess.current;
      if (!member || isRoleRestricted(member, "my-work")) return;
      void queryClient.prefetchQuery({ ...openingWorkQuery(member), staleTime: STALE_TIME.standard });
    }, WARM_UP_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [queryClient, recentKey]);

  return useCallback(async (): Promise<RecordCommand[]> => {
    if (!access || !recentKey) return [];
    const tooLate = new Promise<undefined>((resolve) => window.setTimeout(resolve, OPENING_WAIT_MS));
    const inTime = <T>(answer: Promise<T>) => Promise.race([answer.catch(() => undefined), tooLate]);
    const readWork = async () => {
      const query = openingWorkQuery(access);
      const work = await inTime(queryClient.fetchQuery({ ...query, staleTime: STALE_TIME.short }));
      if (work) return work;
      const earlier = queryClient.getQueryState(query.queryKey);
      return earlier?.status === "success" && !earlier.isInvalidated ? earlier.data : undefined;
    };
    const readRecentRecords = async () => {
      const { recentRecords } = await loadOpeningParts();
      return queryClient.fetchQuery({
        queryKey: ["command-search", sessionScopeKey(access), "recent", readRecent(recentKey), openId ?? null],
        queryFn: ({ signal }) => recentRecords(recentKey, openId, access, withRequestTimeout(signal)),
        staleTime: STALE_TIME.short,
        retry: false,
        meta: { shellBackground: true },
      });
    };
    const [parts, work, recentlyOpened = []] = await Promise.all([
      inTime(loadOpeningParts()),
      isRoleRestricted(access, "my-work") ? undefined : readWork(),
      inTime(readRecentRecords()),
    ]);
    const waiting = parts && work ? parts.waitingRecords(work, access) : [];
    // A record whose work already stands above is not named twice.
    const named = new Set(waiting.map(({ label }) => label));
    return [...waiting, ...recentlyOpened.filter(({ label }) => !named.has(label))];
  }, [access, queryClient, recentKey, openId]);
}

/** The two ways the command menu finds records: for the typed words, and as it opens. */
export function useCommandRecords(access: WorkspaceAccess | undefined) {
  const recent = useRecentKey(access);
  return { searchRecords: useRecordSearch(access, recent), openingRecords: useOpeningRecords(access, recent) };
}
