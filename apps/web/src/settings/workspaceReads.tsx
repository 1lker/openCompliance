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
import { PageFailure } from "../ui/layout";

/** The parts of Settings › Workspace that read on their own, in page order, with the name the page banner gives each. */
const workspaceParts = {
  auth: "sign-in method",
  setupCheck: "the setup check",
  signingKeys: "signing keys",
  restoreDrills: "restore drills",
} as const;

export type WorkspacePart = keyof typeof workspaceParts;

const partOrder = Object.keys(workspaceParts) as WorkspacePart[];

const singleLoadTitle: Record<WorkspacePart, string> = {
  auth: "Could not load sign-in method",
  setupCheck: "Could not run the setup check",
  signingKeys: "Signing keys could not be loaded",
  restoreDrills: "Restore drills could not be loaded",
};

const singleRefreshTitle: Record<WorkspacePart, string> = {
  auth: "Sign-in method could not be refreshed",
  setupCheck: "The setup check could not be refreshed",
  signingKeys: "Signing keys could not be loaded",
  restoreDrills: "Restore drills could not be loaded",
};

/** How one part stands: whether its last read failed, whether it has an earlier result to show, and how to read it again. */
type PartRead = {
  failed: boolean;
  hasResult: boolean;
  loadedAt?: string | number | Date;
  isRetrying?: boolean;
  retry: () => void;
};

type Reads = Partial<Record<WorkspacePart, PartRead>>;

const ReportContext = createContext<((part: WorkspacePart, read: PartRead | undefined) => void) | undefined>(undefined);
const ReadsContext = createContext<Reads>({});

/** Collects how each part of Settings › Workspace stands, so the page can report failures once. */
export function WorkspaceReads({ children }: { children: ReactNode }) {
  const [reads, setReads] = useState<Reads>({});
  const report = useCallback((part: WorkspacePart, read: PartRead | undefined) => {
    setReads((current) => {
      const known = current[part];
      if (!read) {
        if (!known) return current;
        const { [part]: _gone, ...rest } = current;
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

/**
 * Tells the Workspace page how this section's read stands. Returns `true` when coordinated
 * inside `WorkspaceReads` so the section suppresses its own local `PageFailure` banner.
 */
export function useWorkspaceRead(
  part: WorkspacePart,
  { failed, hasResult, loadedAt, isRetrying, retry }: PartRead,
): boolean {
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
  return report !== undefined;
}

/** "a", "a and b", "a, b and c". */
function list(names: string[]) {
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

function capitalize(text: string) {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * The one failure banner for Settings › Workspace (DESIGN.md 4.5): names every part that failed
 * and retries all of them from one Retry button.
 */
export function WorkspaceReadsBanner() {
  const reads = useContext(ReadsContext);
  const failed = partOrder.filter((part) => reads[part]?.failed);
  if (failed.length === 0) return null;
  const emptyParts = failed.filter((part) => !reads[part]?.hasResult);
  const earlierParts = failed.filter((part) => reads[part]?.hasResult);
  const isRetrying = failed.some((part) => reads[part]?.isRetrying);
  const retry = () => failed.forEach((part) => reads[part]?.retry());

  if (emptyParts.length > 0) {
    const single = emptyParts.length === 1 && earlierParts.length === 0 ? emptyParts[0] : undefined;
    const title = single
      ? singleLoadTitle[single]
      : `Could not load ${list(emptyParts.map((part) => workspaceParts[part]))}`;
    const description = earlierParts.length > 0
      ? `Showing earlier results for ${list(earlierParts.map((part) => workspaceParts[part]))}.`
      : single === "auth"
        ? "Try again to check how this workspace signs members in."
        : undefined;
    return (
      <PageFailure
        kind="load"
        title={title}
        description={description}
        isRetrying={isRetrying}
        onRetry={retry}
      />
    );
  }

  const single = earlierParts.length === 1 ? earlierParts[0] : undefined;
  const singleRead = single ? reads[single] : undefined;
  const title = single
    ? singleRefreshTitle[single]
    : `${capitalize(list(earlierParts.map((part) => workspaceParts[part])))} could not be refreshed`;
  const description = single === "signingKeys" || single === "restoreDrills"
    ? (singleRead?.loadedAt ? undefined : "Showing the last loaded page.")
    : undefined;
  return (
    <PageFailure
      kind="refresh"
      title={title}
      description={description}
      loadedAt={single ? singleRead?.loadedAt : undefined}
      isRetrying={isRetrying}
      onRetry={retry}
    />
  );
}
