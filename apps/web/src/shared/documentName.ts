import { i18n } from "../i18n";

/** What a linked document is called. The API leaves the title or file name out for a member who may not open documents. */
export function documentName(name: string | null | undefined): string {
  return name || i18n.t("record.linkedDocument", { ns: "common" });
}
