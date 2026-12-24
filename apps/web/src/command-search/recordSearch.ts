import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { myWorkQuery } from "../my-work/queries";
import { sessionScopeKey } from "../shared/access";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import type { OpeningSection, RecordCommand } from "../ui/CommandMenu";
import { isRoleRestricted } from "../workspace-session/selectors";
import { groupRecent, OPENING_ROWS, readRecent, recentToRead, useRecentKey } from "./recent";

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

/** After a full load the shell and the page load first; the menu's code follows once those had this long. */
const WARM_UP_DELAY_MS = 2_000;

const loadOpeningParts = () => import("./openingRecords");

/** The member's own queue, shared with My work, so a change made there counts here. A failed read is no failure of the page. */
const openingWorkQuery = (access: WorkspaceAccess) => ({ ...myWorkQuery(access), meta: { shellBackground: true } });

/**
 * What the command menu lists before anything is typed, above its commands: the work that waits on the member, then the
 * records they opened last. Calling it starts both reads, and an answer from the last half minute is used again. A part
 * that fails or is refused is empty.
 */
function useOpeningRecords(access: WorkspaceAccess | undefined, recent: ReturnType<typeof useRecentKey>) {
  const { t } = useTranslation("shell-home");
  const { t: workLabel } = useTranslation("workspace-admin");
  const queryClient = useQueryClient();
  const { key: recentKey, openId } = recent;
  const isSignedIn = access !== undefined;

  // Only the code is loaded ahead. The records are read when the member reaches for the menu, so others cost none.
  useEffect(() => {
    if (!isSignedIn) return;
    const timer = window.setTimeout(() => void loadOpeningParts().catch(() => undefined), WARM_UP_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [isSignedIn]);

  return useCallback((): OpeningSection[] => {
    if (!access || !recentKey) return [];
    const readWork = async () => {
      const [{ waitingRecords }, work] = await Promise.all([
        loadOpeningParts(),
        queryClient.fetchQuery({ ...openingWorkQuery(access), staleTime: STALE_TIME.short }),
      ]);
      return waitingRecords(work, access, openId);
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
    const orNone = (records: Promise<RecordCommand[]>) => records.catch((): RecordCommand[] => []);
    const recentCount = recentToRead(recentKey, openId, access).length;
    return [
      ...(isRoleRestricted(access, "my-work") ? [] : [
        { id: "waiting", group: workLabel("myWork.group.waitingForYou"), rows: OPENING_ROWS, records: orNone(readWork()) },
      ]),
      ...(recentCount === 0 ? [] : [
        { id: "recent", group: t("states.recentlyOpened"), rows: Math.min(OPENING_ROWS, recentCount), records: orNone(readRecentRecords()) },
      ]),
    ];
  }, [access, queryClient, recentKey, openId, t, workLabel]);
}

/** The two ways the command menu finds records: for the typed words, and as it opens. */
export function useCommandRecords(access: WorkspaceAccess | undefined) {
  const recent = useRecentKey(access);
  return { searchRecords: useRecordSearch(access, recent), openingRecords: useOpeningRecords(access, recent) };
}
