import { useTranslation } from "react-i18next";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { InlineFacts, MachineText } from "../ui/layout";
import { ProofRow } from "../ui/layout/ProofRows";
import type { CodeCheck } from "./transport";
import { formatInlineCount } from "../i18n/securityOperations";

/** How many pull requests show before the rest is one press away. */
const PREVIEW_ROWS = 5;

const TONES = { failed: "danger", insufficient_evidence: "gap", passed: "good" } as const;

/** The host whose name needs no mention. */
const USUAL_HOST = "github.com";

/** The repository, after its host when that is another one: a job may send any address, and the row links it. */
function repositoryOf(check: CodeCheck): string {
  const { host } = new URL(check.url);
  return host === USUAL_HOST ? check.repository : `${host}/${check.repository}`;
}

/**
 * What the check of infrastructure code said about the latest pull requests, before anything is applied. It stands
 * apart from the runs and never counts as the test's result: a run reads the account, this reads a plan.
 */
export function CodeChecks({ checks }: { checks: readonly CodeCheck[] }) {
  const { t } = useTranslation("security-operations");
  if (checks.length === 0) return null;
  return (
    <DecisionGroup title={t("codeChecks.title")} count={checks.length} hint={t("codeChecks.hint")} preview={PREVIEW_ROWS}>
      {checks.map((check) => {
        const first = check.resources[0];
        const more = check.resourceCount - 1;
        return (
          <ProofRow
            key={`${check.url} ${check.plan}`}
            tone={TONES[check.result]}
            title={t("tests.pullRequest", { number: check.pullRequest })}
            detail={(
              <InlineFacts items={[
                repositoryOf(check),
                check.plan,
                ...(first ? [<MachineText key="resource" as="span" type="supporting">
                  {more > 0 ? t("tests.moreCodes", { lead: first, number: formatInlineCount(more) }) : first}
                </MachineText>] : []),
                ...(check.result === "failed" && !check.isNew ? [t("codeChecks.before")] : []),
                ...(check.isExcepted ? [t("codeChecks.excepted")] : []),
              ]} />
            )}
            state={t(`codeChecks.${check.result}`)}
            date={check.reportedAt}
            withTime
            href={check.url}
          />
        );
      })}
    </DecisionGroup>
  );
}
