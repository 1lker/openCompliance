import { createContext, useContext } from "react";

/** What the connection page already says above a connector's own regions, so a region does not say it again. */
export type RunNotice = {
  /** A run is in progress; the Tests heading says so. */
  running: boolean;
  /** The page's notice explains why the latest run could not read its source. */
  sourceNamed: boolean;
};

export const RunNoticeContext = createContext<RunNotice>({ running: false, sourceNamed: false });

export function useRunNotice(): RunNotice {
  return useContext(RunNoticeContext);
}
