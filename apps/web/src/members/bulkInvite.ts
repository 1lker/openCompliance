import { EMAIL_MAX, TITLE_MAX } from "../shared/limits";

/** One person a bulk invitation adds: their contact email and the name they are listed under. */
export type InvitedPerson = { email: string; name: string };

/** A line of the list that adds no one, and why. */
export type SkippedLine = { line: number; text: string; reason: "no_email" | "invalid_email" | "repeated" | "long_name" };

export type InvitationList = { people: InvitedPerson[]; skipped: SkippedLine[] };

const EMAIL = /^[^\s@]+@[^\s@]+$/;

/** Splits one line of CSV into its fields: commas, semicolons or tabs separate them, and double quotes may wrap one. */
function fields(line: string): string[] {
  const out: string[] = [];
  let current = "";
  let quoted = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (quoted) {
      if (character === "\"" && line[index + 1] === "\"") {
        current += "\"";
        index += 1;
      } else if (character === "\"") {
        quoted = false;
      } else {
        current += character;
      }
    } else if (character === "\"" && current.trim() === "") {
      quoted = true;
      current = "";
    } else if (character === "," || character === ";" || character === "\t") {
      out.push(current.trim());
      current = "";
    } else {
      current += character;
    }
  }
  out.push(current.trim());
  return out;
}

/** The address inside `Name <name@example.com>`, or the field itself. */
function address(field: string): { email: string; name: string } {
  const angle = /^(.*)<([^<>]+)>$/.exec(field);
  if (angle) return { email: (angle[2] ?? "").trim(), name: (angle[1] ?? "").trim().replace(/^"|"$/g, "") };
  return { email: field, name: "" };
}

/** A name from an address's local part, such as "Ada Lovelace" from ada.lovelace@example.com. */
export function nameFromEmail(email: string): string {
  const local = email.split("@")[0] ?? "";
  const words = local.split(/[._+-]+/).filter(Boolean);
  if (words.length === 0) return local;
  return words.map((word) => word.charAt(0).toUpperCase() + word.slice(1)).join(" ");
}

function hasControl(value: string) {
  return [...value].some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code < 0xa0);
  });
}

/**
 * Reads a pasted list or a CSV file of the people to invite. Each line names one person by email, with an optional
 * name beside it (`Ada Lovelace, ada@example.com`, `Ada Lovelace <ada@example.com>`), or lists several addresses. A
 * first line with an "email" column is a header: its "name" column, when there is one, gives each person's name. An
 * address that appears twice is invited once; a line with no usable address is listed as skipped, with why.
 */
export function readInvitationList(text: string): InvitationList {
  const lines = text.replace(/^﻿/, "").split(/\r\n|\n|\r/);
  const people: InvitedPerson[] = [];
  const skipped: SkippedLine[] = [];
  const seen = new Set<string>();
  let emailColumn = -1;
  let nameColumn = -1;
  const first = lines.findIndex((line) => line.trim() !== "");
  if (first >= 0) {
    const header = fields(lines[first] ?? "").map((field) => field.toLowerCase());
    const email = header.findIndex((field) => field === "email" || field === "e-mail" || field === "email address");
    if (email >= 0) {
      emailColumn = email;
      nameColumn = header.findIndex((field) => field === "name" || field === "display name" || field === "full name");
    }
  }
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (line === "" || (emailColumn >= 0 && index === first)) return;
    const row = fields(line);
    let found: { email: string; name: string }[];
    if (emailColumn >= 0) {
      const named = row[nameColumn] ?? "";
      found = [{ ...address(row[emailColumn] ?? ""), name: nameColumn >= 0 ? named : "" }];
      if (found[0] && !found[0].email) found = [];
    } else {
      const addresses = row.map(address).filter((entry) => entry.email.includes("@"));
      const others = row.filter((field) => field !== "" && !field.includes("@"));
      found = addresses.length === 1 && others.length > 0
        ? [{ email: addresses[0]?.email ?? "", name: addresses[0]?.name || others.join(" ") }]
        : addresses;
    }
    if (found.length === 0) {
      skipped.push({ line: index + 1, text: line, reason: "no_email" });
      return;
    }
    for (const entry of found) {
      const email = entry.email.trim();
      if (!EMAIL.test(email) || [...email].length > EMAIL_MAX || hasControl(email)) {
        skipped.push({ line: index + 1, text: email || line, reason: "invalid_email" });
        continue;
      }
      const key = email.toLowerCase();
      if (seen.has(key)) {
        skipped.push({ line: index + 1, text: email, reason: "repeated" });
        continue;
      }
      const name = entry.name.trim() || nameFromEmail(email);
      if (hasControl(name) || [...name].length > TITLE_MAX) {
        skipped.push({ line: index + 1, text: email, reason: "long_name" });
        continue;
      }
      seen.add(key);
      people.push({ email, name });
    }
  });
  return { people, skipped };
}

/** Why a line was skipped, as the list of skipped lines says it. */
export const skippedReasons: Record<SkippedLine["reason"], string> = {
  no_email: "no email address",
  invalid_email: "not an email address",
  repeated: "listed twice",
  long_name: `name over ${TITLE_MAX} characters`,
};
