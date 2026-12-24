import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { evidenceItemKeys } from "../evidence-items/queryKeys";
import { testTitle } from "../i18n/testTitles";
import { withRequestTimeout } from "../shared/timeouts";
import { testHref } from "../test-catalog/display";
import { ListRow, RowGoEnd, Rows } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { formatCount } from "../ui/format";
import { Mark } from "../ui/marks/Mark";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { listControlTests } from "./controlTestsTransport";
import type { Control } from "./transport";

/** The most failed checks a control's panel names; the record lists them all. */
const MAX_FAILED = 5;

/**
 * The failed checks behind the health line, by name, so the panel answers which ones without opening the record. The
 * health also counts checks linked to the control by hand: the record names those, and the last line counts them.
 */
export function ControlPeekNeeds({ access, control, recordHref }: { access: WorkspaceAccess; control: Control; recordHref: string }) {
  const { t } = useTranslation("controls-frameworks");
  const failedCount = control.retirement || control.applicability === "excluded" ? 0 : control.health?.failedChecks ?? 0;
  const query = useQuery({
    queryKey: evidenceItemKeys.tests(access, control.id),
    queryFn: ({ signal }) => listControlTests(access, control.id, withRequestTimeout(signal)),
    enabled: failedCount > 0,
    meta: { shellBackground: true },
  });
  const failed = query.data?.tests.filter((test) => test.result === "failed") ?? [];
  if (failed.length === 0) return null;
  const named = failed.slice(0, MAX_FAILED);
  const more = Math.max(failed.length, query.data?.health.failedChecks ?? 0) - named.length;
  return (
    <PeekBlock title={t("failedChecksTitle")} isFramed>
      <Rows aria-label={t("failedChecksTitle")}>
        {named.map((test) => (
          <ListRow key={`${test.provider}:${test.ruleId}`}
            title={<Mark inline kind="connector" id={test.provider}>{testTitle(test.title)}</Mark>}
            href={testHref(test.ruleId)} status={<RowGoEnd />} />
        ))}
      </Rows>
      {more > 0 && <Text><ActionLink isFlush href={recordHref} label={t("moreFailedChecks", { count: more, value: formatCount(more) })} /></Text>}
    </PeekBlock>
  );
}
