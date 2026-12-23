import { ID_MAX } from "./limits";

const VALID_ID_PATTERN = new RegExp(`^[a-z0-9_-]{1,${ID_MAX}}$`);
const ISO_TIMESTAMP_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;

/** Whether `value` is a non-null, non-array object suitable for field-by-field decoding. */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Whether `value` is a non-negative safe integer (`0, 1, 2, ...`). */
export function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Whether `value` is a strictly positive safe integer (`1, 2, ...`). */
export function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

/** Whether `value` is a string that parses as a finite timestamp via `Date.parse`. */
export function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

/** Whether `value` is a strict RFC 3339 / ISO-8601 timestamp string that parses to a finite instant. */
export function isIsoTimestamp(value: unknown): value is string {
  return typeof value === "string" && ISO_TIMESTAMP_PATTERN.test(value) && Number.isFinite(Date.parse(value));
}

/** Whether `value` is `null` or a parseable timestamp string. */
export function isNullableTimestamp(value: unknown): value is string | null {
  return value === null || isTimestamp(value);
}

/** Whether `value` is a non-empty string (`length > 0`). */
export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

/** Whether `value` is a handover note: the reason an administrator gave for handing a record over. */
export function isHandoverNote(value: unknown): value is Record<string, unknown> & { reason: string } {
  return isRecord(value) && isNonEmptyString(value.reason);
}

/** Whether `value` is a string with at least one non-whitespace character (`trim().length > 0`). */
export function isNonBlankString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/** Whether `value` is `null` or a string. */
export function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

/** Whether `value` is `undefined`, `null`, or a string. */
export function isOptionalString(value: unknown): value is string | null | undefined {
  return value === undefined || value === null || typeof value === "string";
}

/** Whether `value` is `null` or a boolean. */
export function isNullableBoolean(value: unknown): value is boolean | null {
  return value === null || typeof value === "boolean";
}

/** Whether `value` is an array containing only strings. */
export function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

/** Whether `value` is a string belonging to the given list or set of allowed literals. */
export function isOneOf<T extends string>(
  values: readonly T[] | ReadonlySet<T>,
  value: unknown,
): value is T {
  if (typeof value !== "string") return false;
  return values instanceof Set ? values.has(value as T) : (values as readonly string[]).includes(value);
}

/**
 * Whether `value` is a non-empty single-line string of at most `maxLength` UTF-16 code units
 * with no ASCII control characters (including `\r`, `\n`, `\t`, `\0`). Use for wire metadata fields
 * such as Prowler finding identifiers and headers; use `isValidText` / `isTrimmedText` for
 * user-authored multiline text fields.
 */
export function isBoundedText(value: unknown, maxLength: number): value is string {
  return typeof value === "string"
    && value.length > 0
    && value.length <= maxLength
    && !CONTROL_CHAR_PATTERN.test(value);
}

/** Number of Unicode scalar values (code points) in `value`, matching Rust's `str::chars().count()`. */
export function codePointLength(value: string): number {
  return [...value].length;
}

/** Trims Unicode whitespace from both ends of `value`, matching Rust's `str::trim()`. */
export function trimProgramText(value: string): string {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
}

/**
 * Whether `value` is a non-empty string containing no NUL byte (`\0`) and at most `maxCodePoints`
 * Unicode code points (newlines and tabs are permitted, matching Rust's `validation::text`).
 */
export function isValidText(value: unknown, maxCodePoints: number): value is string {
  return typeof value === "string"
    && value.length > 0
    && !value.includes("\0")
    && codePointLength(value) <= maxCodePoints;
}

/**
 * Whether `value` satisfies `isValidText(value, maxCodePoints)` and has no leading or trailing
 * Unicode whitespace (`value === trimProgramText(value)`).
 */
export function isTrimmedText(value: unknown, maxCodePoints: number): value is string {
  return isValidText(value, maxCodePoints) && value === trimProgramText(value);
}

/** Whether `value` matches the backend `valid_id` grammar (`[a-z0-9_-]{1,64}`). */
export function isValidId(value: unknown): value is string {
  return typeof value === "string" && VALID_ID_PATTERN.test(value);
}

/** Record authors can be service accounts. Owners and assignees must remain members. */
export function isRecordActorId(value: unknown): value is string {
  return isValidId(value) || (typeof value === "string" && /^service:[1-9][0-9]{0,18}$/.test(value));
}

/** Whether `value` is a record's ID as the server writes it: a positive 64-bit integer in decimal. */
export function isProgramRecordId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}
