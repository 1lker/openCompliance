/** The title a chosen file suggests: its name without the ending. */
function titleFromFile(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(0, dot) : name;
}

/** The title after a file is chosen: the file's own name, unless the person wrote a title themselves. */
export function titleForFile(title: string, previous: File | null, chosen: File | null): string {
  if (!chosen) return title;
  const isOwnTitle = title.trim() !== "" && (previous === null || title !== titleFromFile(previous.name));
  return isOwnTitle ? title : titleFromFile(chosen.name);
}
