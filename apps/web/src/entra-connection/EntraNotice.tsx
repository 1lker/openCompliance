import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { DateText } from "../ui/DateText";
import { PageFailure } from "../ui/layout";
import { views } from "../workspace-nav";
import { notObservedReads, type NotObservedRead } from "./notObserved";
import type { EntraConnection } from "./transport";
import type { EntraDataFailure } from "./useEntraConnection";
import { ActionLink } from "../ui/layout/ActionLink";

const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

const insufficientText = () => connectorText("providers.entra.theResultIsInsufficientEvidenceNotAFailure");

/**
 * Why a run that read nothing from Microsoft Graph read nothing: the credential was refused, the
 * certificate's key is not RSA, or it could not sign in for another reason the run kept.
 */
function nothingRead({ health, lastRun }: EntraConnection) {
  const failure = lastRun?.signInFailure ?? null;
  if (health === "revoked" || failure === "refused") {
    return {
      title: connectorText("providers.entra.microsoftEntraIDRefusedTheAppSCredential"),
      description: connectorText("providers.entra.nothingWasReadFromMicrosoftGraphInThe", { v0: insufficientText() }),
    };
  }
  if (failure === "not_rsa_key") {
    return {
      title: connectorText("providers.entra.theCertificateSPrivateKeyIsNotAn"),
      description: connectorText("providers.entra.microsoftSCertificateSignInNeedsAnRSA"),
    };
  }
  if (failure === "unreadable") {
    return {
      title: connectorText("providers.entra.nothingWasReadFromMicrosoftGraph"),
      description: connectorText("providers.entra.theLatestRunCouldNotSignInThe", { v0: insufficientText() }),
    };
  }
  if (failure === "unavailable") {
    return {
      title: connectorText("providers.entra.nothingWasReadFromMicrosoftGraph"),
      description: connectorText("providers.entra.theLatestRunCouldNotSignInMicrosoft", { v0: insufficientText() }),
    };
  }
  return {
    title: connectorText("providers.entra.nothingWasReadFromMicrosoftGraph"),
    description: connectorText("providers.entra.theLatestRunObservedNothingFromTheTenant", { v0: insufficientText() }),
  };
}

function someNotObserved(reads: NotObservedRead[]) {
  const named = (state: NotObservedRead["state"]) => listFormat().format(
    reads.filter((read) => read.state === state).map((read) => read.fact),
  );
  const sentences = [
    reads.some((read) => read.state === "refused") && connectorText("providers.entra.microsoftRefused", { v0: named("refused") }),
    reads.some((read) => read.state === "unread") && connectorText("providers.entra.couldNotBeReadInFull", { v0: named("unread") }),
  ].filter(Boolean);
  return {
    title: connectorText("providers.entra.someFactsWereNotObserved"),
    description: connectorText("providers.entra.resultsThatDependOnThemAreInsufficientEvidence", { v0: sentences.join(" ") }),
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.entra.microsoftEntraIDDataCouldNotBeRefreshed")}
          description={dataFailure.connectionLoadedAt
            ? <>{tProvider("providers.common.showingConnectionResultsLoadedAt")} <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : tProvider("providers.common.tryAgain")}
          isRetrying={dataFailure.retrying}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.entra.microsoftEntraIDDataAndTheTestsCatalog")}
          loadedAt={loadedAt ?? undefined}
          description={loadedAt ? undefined : tProvider("providers.common.tryAgain")}
          isRetrying={dataFailure.retrying}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.entra.microsoftEntraIDDataCouldNotBeRefreshed2")}
          loadedAt={dataFailure.connectionLoadedAt ?? undefined}
          description={dataFailure.connectionLoadedAt ? undefined : tProvider("providers.common.tryAgain")}
          isRetrying={dataFailure.retrying}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.common.theTestsCatalogCouldNotBeRefreshed")}
          loadedAt={dataFailure.testsLoadedAt ?? undefined}
          description={dataFailure.testsLoadedAt ? undefined : tProvider("providers.common.tryAgain")}
          isRetrying={dataFailure.retrying}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.common.theTestsCatalogCouldNotBeLoaded")}
          description={tProvider("providers.entra.additionalMicrosoftEntraIDAndMicrosoft365Tests")}
          isRetrying={dataFailure.retrying}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={tProvider("providers.entra.microsoftEntraIDIsDisconnected2")}
        description={tProvider("providers.entra.scheduledRunsAreStoppedAndEarlierResultsStay4")}
        endContent={<ActionLink href={views.connectors.href} label={tProvider("providers.common.openConnectors")} />}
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
      title={tProvider("providers.entra.administratorsDifferFromTheRosterCount", { count: differences, amount: formatCount(differences) })}
      description={tProvider("providers.entra.coverageStaysPartialUntilEachDifferenceIsDecided")}
    />
  );
}
