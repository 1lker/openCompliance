import type { GoogleCloudExclusion } from "./transport";

const FOLDER_PREFIX = "folders/";

export function isFolder(resource: string): boolean {
  return resource.startsWith(FOLDER_PREFIX);
}

/** The project ID or folder number of `projects/<id>` or `folders/<number>`. */
export function resourceId(resource: string): string {
  return resource.slice(resource.indexOf("/") + 1);
}

/** How many projects go unread, each counted once; null when there is none. One the organization no longer lists is not counted. */
export function leftOutProjectCount(leftOut: readonly GoogleCloudExclusion[]): number | null {
  const projects = new Set<string>();
  for (const { projects: unread } of leftOut) unread.forEach((project) => projects.add(project));
  return projects.size || null;
}
