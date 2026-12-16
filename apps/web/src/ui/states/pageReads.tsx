import { i18n } from "../../i18n";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { PageFailure } from "../layout";

const t = i18n.getFixedT(null, "shell-home");

/** How one part stands: whether its last read failed, whether it has an earlier result to show, and how to read it again. */
export type PartRead = {
  failed: boolean;
  hasResult: boolean;
  /** When the result the part still shows was loaded; the banner names it when only this part failed. */
  loadedAt?: string | number | Date;
  isRetrying?: boolean;
  retry: () => void;
};

type Reads<P extends string> = Partial<Record<P, PartRead>>;

/** Words the banner uses when exactly one part failed, where the generic sentence would read badly. */
export type SingleFailureWords<P extends string> = {
  /** Title when the one failed part has nothing to show. */
  loadTitle?: Partial<Record<P, string>>;
  /** Description under that title. */
  loadDescription?: Partial<Record<P, string>>;
  /** Title when the one failed part still shows an earlier result. */
  refreshTitle?: Partial<Record<P, string>>;
  /** Description under that title when the part gives no `loadedAt`. */
  refreshDescription?: Partial<Record<P, string>>;
};

/** "a", "a and b", "a, b and c". */
function list(names: string[]) {
  return names.length < 2 ? names.join("") : t("states.and", { first: names.slice(0, -1).join(", "), last: names.at(-1) });
}

function capitalize(text: string) {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * One banner for a page whose parts read on their own (DESIGN.md 4.5). `parts` names each part, in page order, as the
 * banner says it. Each part reports how its read stands with `useRead` and never draws its own banner; the page shows
 * `Banner`, which names every part that failed and retries all of them with one Retry. It is the error when a failed
 * part has nothing to show, and the warning while every failed part still shows an earlier result.
 */
export function createPageReads<P extends string>(parts: Record<P, string>, words: SingleFailureWords<P> = {}) {
  const partOrder = Object.keys(parts) as P[];
  const ReportContext = createContext<((part: P, read: PartRead | undefined) => void) | undefined>(undefined);
  const ReadsContext = createContext<Reads<P>>({});

  /** Collects how each part stands, so the page can say it once. */
  function Provider({ children }: { children: ReactNode }) {
    const [reads, setReads] = useState<Reads<P>>({});
    const report = useCallback((part: P, read: PartRead | undefined) => {
      setReads((current) => {
        const known = current[part];
        if (!read) {
          if (!known) return current;
          const rest = { ...current };
          delete rest[part];
          return rest;
        }
        if (
          known
          && known.failed === read.failed
          && known.hasResult === read.hasResult
          && known.loadedAt === read.loadedAt
          && known.isRetrying === read.isRetrying
          && known.retry === read.retry
        ) {
          return current;
        }
        return { ...current, [part]: read };
      });
    }, []);
    return (
      <ReportContext.Provider value={report}>
        <ReadsContext.Provider value={reads}>{children}</ReadsContext.Provider>
      </ReportContext.Provider>
    );
  }

  /** Tells the page how this part stands. */
  function useRead(part: P, { failed, hasResult, loadedAt, isRetrying, retry }: PartRead) {
    const report = useContext(ReportContext);
    const latest = useRef(retry);
    useLayoutEffect(() => {
      latest.current = retry;
    }, [retry]);
    const run = useCallback(() => latest.current(), []);
    useEffect(() => {
      report?.(part, { failed, hasResult, loadedAt, isRetrying, retry: run });
    }, [report, part, failed, hasResult, loadedAt, isRetrying, run]);
    useEffect(() => () => report?.(part, undefined), [report, part]);
  }

  /** The page's one failure banner; nothing while every part reads. */
  function Banner() {
    const reads = useContext(ReadsContext);
    const failed = partOrder.filter((part) => reads[part]?.failed);
    if (failed.length === 0) return null;
    const empty = failed.filter((part) => !reads[part]?.hasResult);
    const earlier = failed.filter((part) => reads[part]?.hasResult);
    const isRetrying = failed.some((part) => reads[part]?.isRetrying);
    const retry = () => failed.forEach((part) => reads[part]?.retry());
    const names = (some: P[]) => list(some.map((part) => parts[part]));

    if (empty.length > 0) {
      const single = empty.length === 1 && earlier.length === 0 ? empty[0] : undefined;
      return (
        <PageFailure
          kind="load"
          title={(single && words.loadTitle?.[single]) ?? t("states.failed", { names: names(empty) })}
          description={earlier.length > 0
            ? t("states.earlier", { names: names(earlier) })
            : single && words.loadDescription?.[single]}
          isRetrying={isRetrying}
          onRetry={retry}
        />
      );
    }

    const single = earlier.length === 1 ? earlier[0] : undefined;
    const loadedAt = single ? reads[single]?.loadedAt : undefined;
    return (
      <PageFailure
        kind="refresh"
        title={(single && words.refreshTitle?.[single]) ?? t("states.refresh", { names: capitalize(names(earlier)) })}
        description={single && !loadedAt ? words.refreshDescription?.[single] : undefined}
        loadedAt={loadedAt}
        isRetrying={isRetrying}
        onRetry={retry}
      />
    );
  }

  return { Provider, useRead, Banner };
}
