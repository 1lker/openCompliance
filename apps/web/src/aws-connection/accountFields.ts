import { ROLE_NAME_MAX } from "./constants";

const EXTERNAL_ID = /^[\w+=,.@:/-]{2,1224}$/;
const REGION = /^[a-z]{2}(-[a-z0-9]+)+-\d+$/;
/** A role name, with or without a path before it. */
const ROLE_NAME = /^[\w+=,.@-]+(\/[\w+=,.@-]+)*$/;

/** The Regions of a comma-separated field. */
export function regionNames(value: string): string[] {
  return value.split(",").map((region) => region.trim()).filter(Boolean);
}

/** Whether every Region of a comma-separated field has a Region's shape; an empty field reads them all. */
export function areRegionsValid(value: string): boolean {
  return regionNames(value).every((region) => REGION.test(region));
}

export function isExternalIdValid(value: string): boolean {
  return EXTERNAL_ID.test(value.trim());
}

export function isRoleNameValid(value: string): boolean {
  const name = value.trim();
  return name.length <= ROLE_NAME_MAX && ROLE_NAME.test(name);
}
