import { useCallback, useRef } from "react";

/** The title a chosen file suggests: its name without the ending. */
function titleFromFile(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(0, dot) : name;
}

/**
 * The title a form shows after a file is chosen or cleared: the file's own name, unless the person wrote a title
 * themselves. It remembers the title it filled in last, so clearing the file in between does not turn that one into
 * the person's own.
 */
export function useFileTitle(): (title: string, chosen: File | null) => string {
  const filled = useRef<string | null>(null);
  return useCallback((title, chosen) => {
    if (!chosen || (title.trim() !== "" && title !== filled.current)) return title;
    filled.current = titleFromFile(chosen.name);
    return filled.current;
  }, []);
}
