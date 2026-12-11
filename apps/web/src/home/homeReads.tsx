import {
  createContext,
  Fragment,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { DateText } from "../ui/DateText";
import { PageFailure } from "../ui/layout";

/** How many rows a Home preview lists before its `View all` (DESIGN.md pattern 4): Needs attention and Recent activity. */
export const HOME_PREVIEW_LIMIT = 5;

/** The parts of Home that read on their own, in the order the page banner names them, with the name it gives each. */
const homeParts = {
  queue: "the queue",
  checklist: "the setup checklist",
  counts: "the framework counts",
  activity: "recent activity",
  remediations: "GitHub remediations",
  overdue: "the overdue evidence requests",
  overduePolicies: "the overdue policy acknowledgements",
  scopedEvidence: "the control evidence by program scope",
  githubCoverage: "the recorded GitHub coverage",
  githubSchedule: "the GitHub schedule",
} as const;

export type HomePart = keyof typeof homeParts;

const partOrder = Object.keys(homeParts) as HomePart[];

/** How one part stands: whether its last read failed, whether it has an earlier result to show, and how to read it again. */
type PartRead = { failed: boolean; hasResult: boolean; retry: () => void };

type Reads = Partial<Record<HomePart, PartRead>>;

const ReportContext = createContext<((part: HomePart, read: PartRead | undefined) => void) | undefined>(undefined);
const ReadsContext = createContext<Reads>({});

/** Collects how each part of Home stands, so the page can say it once. */
export function HomeReads({ children }: { children: ReactNode }) {
  const [reads, setReads] = useState<Reads>({});
  const report = useCallback((part: HomePart, read: PartRead | undefined) => {
    setReads((current) => {
      const known = current[part];
      if (!read) {
        if (!known) return current;
        const { [part]: _gone, ...rest } = current;
        return rest;
      }
      if (known && known.failed === read.failed && known.hasResult === read.hasResult && known.retry === read.retry) return current;
      return { ...current, [part]: read };
    });
  }, []);
  return (
    <ReportContext.Provider value={report}>
      <ReadsContext.Provider value={reads}>{children}</ReadsContext.Provider>
    </ReportContext.Provider>
  );
}

/**
 * Tells the page how this part stands. A part never draws its own banner: a failed read is the page's one banner,
 * with the part's heading row carrying the time of what it still shows.
 */
export function useHomeRead(part: HomePart, { failed, hasResult, retry }: PartRead) {
  const report = useContext(ReportContext);
  const latest = useRef(retry);
  useLayoutEffect(() => {
    latest.current = retry;
  }, [retry]);
  const run = useCallback(() => latest.current(), []);
  useEffect(() => {
    report?.(part, { failed, hasResult, retry: run });
  }, [report, part, failed, hasResult, run]);
  useEffect(() => () => report?.(part, undefined), [report, part]);
}

/** "a", "a and b", "a, b and c". */
function list(names: string[]) {
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

function capitalize(text: string) {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * The one banner of Home (DESIGN.md 4.5): it names the parts that could not be read and its one Retry reads each of them
 * again. It is the warning while every failed part still shows an earlier result, and the error when one has nothing to show.
 */
export function HomeReadsBanner() {
  const reads = useContext(ReadsContext);
  const failed = partOrder.filter((part) => reads[part]?.failed);
  if (failed.length === 0) return null;
  const empty = failed.filter((part) => !reads[part]?.hasResult).map((part) => homeParts[part]);
  const earlier = failed.filter((part) => reads[part]?.hasResult).map((part) => homeParts[part]);
  const retry = () => failed.forEach((part) => reads[part]?.retry());
  if (empty.length > 0) {
    return (
      <PageFailure
        kind="load"
        title={`Could not load ${list(empty)}`}
        description={earlier.length > 0 ? `Showing earlier results for ${list(earlier)}.` : undefined}
        onRetry={retry}
      />
    );
  }
  return (
    <PageFailure
      kind="refresh"
      title={`${capitalize(list(earlier))} could not be refreshed`}
      onRetry={retry}
    />
  );
}

/** What a heading row says about a part whose last read failed: when the results it still shows were loaded. */
export function LoadedAt({ value, label = "Loaded" }: { value: string; label?: string }) {
  return <>{label} <DateText value={value} withTime /></>;
}

/** The pieces of a heading row's one supporting line, set apart by middots; nothing when there are none. */
export function metaLine(pieces: Array<ReactNode | false | null | undefined>): ReactNode {
  const present = pieces.filter((piece): piece is ReactNode => piece !== false && piece !== null && piece !== undefined && piece !== "");
  if (present.length === 0) return undefined;
  return present.map((piece, index) => <Fragment key={index}>{index > 0 && " · "}{piece}</Fragment>);
}
