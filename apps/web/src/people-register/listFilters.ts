import type { DeviceFilter } from "./devicesTransport";
import type { AccountFilter } from "./accountsTransport";
import type { SourceView } from "./sourceTransport";

/** The lists of accounts, in the order the Source tab shows them: what needs an answer first. */
export const SOURCE_VIEWS = ["to_confirm", "left_out", "people", "left"] as const satisfies readonly SourceView[];
export const DEVICE_FILTERS = ["all", "attention", "partly_reported", "not_reported", "meets", "unassigned"] as const satisfies readonly DeviceFilter[];
export const ACCOUNT_FILTERS = ["open", "left", "high_access", "no_mfa", "mfa_unknown", "no_person", "ended"] as const satisfies readonly AccountFilter[];
