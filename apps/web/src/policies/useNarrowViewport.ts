import { useEffect, useState } from "react";

const narrowQuery = "(width < 40rem)";

export function useNarrowViewport() {
  const [narrow, setNarrow] = useState(() => typeof window !== "undefined" && window.matchMedia(narrowQuery).matches);
  useEffect(() => {
    const media = window.matchMedia(narrowQuery);
    const update = () => setNarrow(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return narrow;
}
