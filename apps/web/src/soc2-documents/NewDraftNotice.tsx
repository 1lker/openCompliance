import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { Notice } from "../ui/states";
import type { Soc2Document } from "./transport";

/** Over a form that edits an approved document: what saving does to the approval, before anything is typed. */
export default function NewDraftNotice({ document }: { document: Soc2Document }) {
  const { t } = useTranslation("soc2-documents");
  if (document.state === "draft") return null;
  return (
    <Notice status="info" title={t("revision.newDraft")}
      description={t("revision.newDraftHint", { revision: formatCount(document.revision) })} />
  );
}
