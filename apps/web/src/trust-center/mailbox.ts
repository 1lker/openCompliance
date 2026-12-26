import { codePointLength } from "../shared/decoders";
import { EMAIL_MAX } from "../shared/limits";

/** One plain mailbox at a whole domain name, by the API's rule (`valid_mailbox` in `apps/api/crates/core/src/validation.rs`). */
const MAILBOX =
  /^[^\s@,;:<>()[\]\\"?%#\p{Cc}\p{DI}]+@[^\s@.,;:<>()[\]\\"?%#\p{Cc}\p{DI}]+(\.[^\s@.,;:<>()[\]\\"?%#\p{Cc}\p{DI}]+)+$/u;

/** Whether the API takes `value` as the address of a visitor or of the organisation's contact. */
export function isMailbox(value: string): boolean {
  return MAILBOX.test(value) && codePointLength(value) <= EMAIL_MAX;
}
