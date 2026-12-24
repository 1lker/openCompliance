import type { GoogleCloudExclusion } from "./transport";

const FOLDER_PREFIX = "folders/";

export function isFolder(resource: string): boolean {
  return resource.startsWith(FOLDER_PREFIX);
}

/** The project ID or folder number of `projects/<id>` or `folders/<number>`. */
export function resourceId(resource: string): string {
  return resource.slice(resource.indexOf("/") + 1);
}

/** How many projects go unread, each counted once; null when none was found. */
export function leftOutProjectCount(leftOut: readonly GoogleCloudExclusion[]): number | null {
  const projects = new Set<string>();
  for (const { resource, projects: found } of leftOut) {
    if (!isFolder(resource)) projects.add(resourceId(resource));
    else found.forEach((project) => projects.add(project));
  }
  return projects.size || null;
}
