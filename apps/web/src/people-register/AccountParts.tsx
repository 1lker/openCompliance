import { Banner } from "@astryxdesign/core/Banner";
import { useTranslation } from "react-i18next";
import { listText, systemName } from "../access-reviews/accountText";
import type { SystemAccountSource } from "./accountsTransport";

export function systemsText(sources: readonly SystemAccountSource[]): string {
  return listText(sources.map(({ provider }) => systemName(provider)));
}

/** What the list leaves out: systems whose last read failed, with or without an older list, and systems not read yet. */
export function SourceNotices({ sources }: { sources: readonly SystemAccountSource[] }) {
  const { t } = useTranslation("people");
  const kept = sources.filter(({ failed, readAt }) => failed && readAt);
  const missing = sources.filter(({ failed, readAt }) => failed && !readAt);
  const waiting = sources.filter(({ failed, readAt }) => !failed && !readAt);
  return (
    <>
      {missing.length > 0 && (
        <Banner status="warning" title={t("accountList.readFailed", { systems: systemsText(missing) })}
          description={t("accountList.readFailedNone")} />
      )}
      {kept.length > 0 && (
        <Banner status="warning" title={t("accountList.readFailed", { systems: systemsText(kept) })}
          description={t("accountList.readFailedKept")} />
      )}
      {waiting.length > 0 && waiting.length < sources.length && (
        <Banner status="info" title={t("accountList.notReadYet", { systems: systemsText(waiting) })} />
      )}
    </>
  );
}
