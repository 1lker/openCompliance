import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  FILEVAULT_RULE_ID,
  type KandjiConnection,
  type KandjiRunFailure,
} from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const TOKEN_FILE_SETTING = "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE";

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

/** Why a run read nothing when the server did not record a more specific health reason. */
const FAILURES: Record<KandjiRunFailure, { title: string; description: ReactNode }> = {
  secret_unreadable: {
    title: "The API token file could not be read",
    description: (
      <>
        Nothing was read. Check that <SettingCode value={TOKEN_FILE_SETTING} /> names a readable regular file
        (64 KiB max) holding the Kandji (Iru) Bearer API token, then run again.
      </>
    ),
  },
  token_refused: {
    title: "Kandji (Iru) refused the API token",
    description: (
      <>
        Nothing was read. The Bearer API token may have been revoked or its creator deleted: create a read-only token
        under a dedicated service admin account, update <SettingCode value={TOKEN_FILE_SETTING} />, then run again.
      </>
    ),
  },
  unavailable: {
    title: "Kandji (Iru) could not be reached",
    description:
      "Nothing was read. Confirm the tenant API origin is reachable and that API and Prism access are enabled on your tenant (ask your Customer Success Manager if Prism endpoints are not available), then run again.",
  },
};

/** Parameter labels matching `apps/api/crates/kandji/src/kandji/rules.rs`. */
export const PARAMETER_NAMES: Record<string, string> = {
  maxDaysSinceLastCheckin: "Check-in age window",
  excludedBlueprintIds: "Excluded blueprints",
};

/**
 * The one notice the page shows, the most pressing first: a refresh or catalog load failure,
 * a disconnected connection, a run failure, a refused permission, a degraded/revoked diagnostic
 * (rate limit, pagination gap, unavailable), then any unset required parameter.
 */
export default function KandjiNotice({ connection, dataFailure }: {
  connection: KandjiConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Kandji (Iru) data could not be refreshed and the tests catalog could not be loaded"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <Banner
          status="warning"
          role="status"
          title="Kandji (Iru) data and the tests catalog could not be refreshed"
          description={loadedAt ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</> : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Kandji (Iru) data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The tests catalog could not be refreshed"
          description={dataFailure.testsLoadedAt
            ? <>Showing test results loaded at <DateText value={dataFailure.testsLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="The tests catalog could not be loaded"
          description="Check links and catalog results for Kandji (Iru) tests could not be loaded. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Kandji (Iru) is disconnected"
        description={(
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect Kandji (Iru) on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run the check again.
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  const diagnostic = connection.healthReason?.trim() || null;

  if (run?.failure) {
    const fallback = FAILURES[run.failure];
    const title = run.failure === "unavailable" && diagnostic ? "Kandji (Iru) could not be read" : fallback.title;
    const description: ReactNode = diagnostic
      ? run.failure === "secret_unreadable" && !diagnostic.includes(TOKEN_FILE_SETTING)
        ? <>{diagnostic} Check <SettingCode value={TOKEN_FILE_SETTING} /> and run again.</>
        : diagnostic
      : fallback.description;
    return <Banner status="error" role="alert" title={title} description={description} />;
  }

  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`Kandji (Iru) did not grant ${missingPermissions.join(", ")}`}
        description={
          diagnostic
            ?? "The FileVault check records insufficient evidence until the API token holds read-only GET permissions for Device information and FileVault (Prism). Never grant Device FileVault recovery key access."
        }
      />
    );
  }

  if (diagnostic) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connection.health === "revoked" ? "Kandji (Iru) API token was refused" : "Kandji (Iru) needs attention"}
        description={diagnostic}
      />
    );
  }

  const missingParameters = run?.filevault.missingParameters ?? [];
  const missingNames = missingParameters.map((name) => PARAMETER_NAMES[name] ?? name);
  if (missingNames.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${listFormat.format(missingNames)} not set`}
        description={(
          <>
            Managed Macs stay undecided and the FileVault check records insufficient evidence until an operator sets the
            required parameter on{" "}
            <Link href={testRecordHref(FILEVAULT_RULE_ID, "settings")} hasUnderline>FileVault Settings</Link>.
          </>
        )}
      />
    );
  }

  return null;
}
