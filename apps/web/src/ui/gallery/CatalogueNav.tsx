import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useState } from "react";
import { COMPACT_MEDIA_QUERY, useMediaQuery } from "../breakpoints";
import { CATALOGUE } from "./catalogue";

/** The id of the group whose heading was last scrolled past the top third of the window. */
function useCurrentGroup(ids: readonly string[]): string | null {
  const [current, setCurrent] = useState<string | null>(ids[0] ?? null);
  useEffect(() => {
    const headings = ids.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => el !== null);
    if (headings.length === 0 || typeof IntersectionObserver === "undefined") return undefined;
    const visible = new Set<string>();
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target.id);
        else visible.delete(entry.target.id);
      }
      const first = ids.find((id) => visible.has(id));
      if (first) setCurrent(first);
    }, { rootMargin: "0px 0px -66% 0px" });
    headings.forEach((heading) => observer.observe(heading));
    return () => observer.disconnect();
  }, [ids]);
  return current;
}

/**
 * The catalogue's side navigation: every component family under its category, a filter that narrows the list by
 * name, and the family in view marked as current. Below 1024 px it sits above the page, folded.
 */
export function CatalogueNav() {
  const [query, setQuery] = useState("");
  const ids = useMemo(() => CATALOGUE.flatMap((category) => category.entries.map((entry) => entry.id)), []);
  const current = useCurrentGroup(ids);
  const needle = query.trim().toLowerCase();
  const categories = CATALOGUE
    .map((category) => ({
      ...category,
      entries: needle === "" || category.title.toLowerCase().includes(needle)
        ? category.entries
        : category.entries.filter((entry) => entry.title.toLowerCase().includes(needle)),
    }))
    .filter((category) => category.entries.length > 0);
  const total = ids.length;
  const isCompact = useMediaQuery(COMPACT_MEDIA_QUERY);

  const list = (
    <>
      <TextInput
        label="Find a component"
        isLabelHidden
        placeholder={`Find among ${total} families`}
        type="search"
        startIcon="search"
        hasClear
        value={query}
        onChange={setQuery}
      />
      {categories.length === 0 ? (
        <Text type="supporting" color="secondary">No component matches.</Text>
      ) : categories.map((category) => (
        <div key={category.id} className="gallery-nav-category">
          <Text type="supporting" color="secondary" id={`gallery-nav-${category.id}`}>{category.title}</Text>
          <ul aria-labelledby={`gallery-nav-${category.id}`} className="gallery-nav-list">
            {category.entries.map((entry) => (
              <li key={entry.id}>
                <a
                  href={`#${entry.id}`}
                  className="gallery-nav-link"
                  aria-current={current === entry.id ? "location" : undefined}
                >
                  {entry.title}
                </a>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </>
  );

  return (
    <nav aria-label="Component families" className="gallery-nav">
      {isCompact ? (
        <details className="gallery-nav-folded">
          <summary>Component families</summary>
          <div className="gallery-nav-body">{list}</div>
        </details>
      ) : <div className="gallery-nav-body">{list}</div>}
    </nav>
  );
}
