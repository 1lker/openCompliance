import { useEffect, useState } from "react";

const narrowQuery = "(width < 40rem)";
/** Below DESIGN.md's 1024 px breakpoint (`AppShell` `lg`) a wide register stacks each row into one cell. */
export const stackedRegisterQuery = "(width < 64rem)";

export function useNarrowViewport(query: string = narrowQuery) {
  const [narrow, setNarrow] = useState(() => typeof window !== "undefined" && window.matchMedia(query).matches);
  useEffect(() => {
    const media = window.matchMedia(query);
    const update = () => setNarrow(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, [query]);
  return narrow;
}
