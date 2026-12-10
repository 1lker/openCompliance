import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { DateText } from "../ui/DateText";
import { views } from "../workspace-nav";
import { notObservedReads, type NotObservedRead } from "./notObserved";
import type { EntraConnection } from "./transport";
import type { EntraDataFailure } from "./useEntraConnection";

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

const INSUFFICIENT = "The result is insufficient evidence, not a failure, and the next run tries again.";

/**
 * Why a run that read nothing from Microsoft Graph read nothing: the credential was refused, the
 * certificate's key is not RSA, or it could not sign in for another reason the run kept.
 */
function nothingRead({ health, lastRun }: EntraConnection) {
  const failure = lastRun?.signInFailure ?? null;
  if (health === "revoked" || failure === "refused") {
    return {
      title: "Microsoft Entra ID refused the app's credential",
      description: `Nothing was read from Microsoft Graph in the latest run. ${INSUFFICIENT}`,
    };
  }
  if (failure === "not_rsa_key") {
    return {
      title: "The certificate's private key is not an RSA key",
      description: "Microsoft's certificate sign-in needs an RSA key, so the latest run could not sign in and read nothing from Microsoft Graph. Create an RSA certificate for the app registration and give the server its PEM file. The result is insufficient evidence, not a failure.",
    };
  }
  if (failure === "unreadable") {
    return {
      title: "Nothing was read from Microsoft Graph",
      description: `The latest run could not sign in: the server could not read the credential file. ${INSUFFICIENT}`,
    };
  }
  if (failure === "unavailable") {
    return {
      title: "Nothing was read from Microsoft Graph",
      description: `The latest run could not sign in: Microsoft's sign-in endpoint could not be reached. ${INSUFFICIENT}`,
    };
  }
  return {
    title: "Nothing was read from Microsoft Graph",
    description: `The latest run observed nothing from the tenant. ${INSUFFICIENT}`,
  };
}

function someNotObserved(reads: NotObservedRead[]) {
  const named = (state: NotObservedRead["state"]) => listFormat.format(
    reads.filter((read) => read.state === state).map((read) => read.fact),
  );
  const sentences = [
    reads.some((read) => read.state === "refused") && `Microsoft refused ${named("refused")}.`,
    reads.some((read) => read.state === "unread") && `${named("unread")} could not be read in full.`,
  ].filter(Boolean);
  return {
    title: "Some facts were not observed",
    description: `${sentences.join(" ")} Results that depend on them are insufficient evidence, not failures. The Access list says which permission and licence each read needs.`,
  };
}

/**
 * The page's one banner, by priority: data load or refresh failures, the connector is disconnected,
 * nothing was read from Microsoft Graph, else some reads were refused or not read in full. What
 * each read needs is a state on its row of the Permissions list, so the banner never repeats it.
 */
export default function EntraNotice({
  connection,
  dataFailure,
}: {
  connection: EntraConnection;
  dataFailure: EntraDataFailure | null;
}) {
  if (dataFailure) {
    const retryAction = (
      <Button label="Retry" isLoading={dataFailure.retrying} onClick={dataFailure.retry} />
    );
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Microsoft Entra ID data could not be refreshed and the tests catalog could not be loaded"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={retryAction}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <Banner
          status="warning"
          role="status"
          title="Microsoft Entra ID data and the tests catalog could not be refreshed"
          description={loadedAt ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</> : "Try again."}
          endContent={retryAction}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Microsoft Entra ID data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={retryAction}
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
          endContent={retryAction}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="The tests catalog could not be loaded"
          description="Additional Microsoft Entra ID and Microsoft 365 tests could not be loaded. Try again."
          endContent={retryAction}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="Microsoft Entra ID is disconnected"
        description="Scheduled runs are stopped and earlier results stay. Reconnect it on Connectors to run the tests again."
        endContent={<Link href={views.connectors.href} hasUnderline>Open Connectors</Link>}
      />
    );
  }
  const { result } = connection;
  if (result?.coverage === "unknown") {
    const { title, description } = nothingRead(connection);
    return <Banner status="warning" title={title} description={description} />;
  }
  const reads = notObservedReads(result);
  if (reads.length > 0) {
    const { title, description } = someNotObserved(reads);
    return <Banner status="warning" title={title} description={description} />;
  }
  const differences = result?.evidence?.differences.length ?? 0;
  if (differences === 0) return null;
  return (
    <Banner
      status="warning"
      title={differences === 1
        ? "1 administrator differs from the roster"
        : `${differences} administrators differ from the roster`}
      description="Coverage stays partial until each difference is decided. Decisions apply from the next run."
    />
  );
}
