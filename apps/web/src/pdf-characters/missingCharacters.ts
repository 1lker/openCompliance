import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { translate } from "../i18n/common";

/** The query parameter that takes a PDF with a mark in the place of each character it cannot show. */
export const ALLOW_MISSING_CHARACTERS = "allowMissingCharacters=true";

/** Most characters the server names in one refusal (`NAMED_CHARACTERS_MAX` in the API's `policies/pdf.rs`). */
const NAMED_CHARACTERS = 20;

/** The characters the server says a PDF cannot show, as one line of text, when that is why it refused. */
export function missingCharacters(error: unknown): string | undefined {
  if (!(error instanceof ApiError) || error.code !== "pdf_characters_missing" || !isRecord(error.payload)) return undefined;
  const { characters } = error.payload;
  if (!Array.isArray(characters) || characters.length === 0) return undefined;
  const named = characters.filter((character) => typeof character === "string").join(" ");
  return characters.length < NAMED_CHARACTERS ? named : `${named} …`;
}

/** What to tell a person whose text or name goes into a document that is signed, when its PDF cannot show it. */
export function missingCharactersRefusal(error: unknown): string | undefined {
  const characters = missingCharacters(error);
  return characters && translate("pdfCharacters.refused", { characters });
}
