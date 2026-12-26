import { BackLink } from "../ui/layout/BackLink";
import { Button } from "@astryxdesign/core/Button";
import { Spinner } from "@astryxdesign/core/Spinner";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type FormEvent, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import {
  entryName, entryPack, frameworkEntries, isEntryActive, type FrameworkEntry,
} from "../framework-packs/frameworkFamilies";
import { packKeys, packsQuery } from "../framework-packs/queries";
import { activatePacks, type PackSummary } from "../framework-packs/transport";
import { hideFirstRun, markFirstRunOpened, markSetupFinishing } from "../home/FirstRunGuide";
import { setupChecklistKeys } from "../home/setupChecklist";
import BulkInviteResultsDialog, { type BulkInviteOutcome } from "../members/BulkInviteResultsDialog";
import { readInvitationList, type InvitedPerson } from "../members/bulkInvite";
import { bulkInvitationEmailFailureKey, sendInvitationEmail, useInvitationEmailAvailable } from "../members/invitationEmail";
import { isLocalAddress } from "../members/LocalAddressBanner";
import { memberKeys } from "../members/queries";
import { addMember, type MemberPreset } from "../members/transport";
import {
  CLOUD_PROVIDER_LABELS, CODE_HOST_LABELS, DATA_KIND_LABELS, DEVICE_MANAGEMENT_LABELS, HEADCOUNT_LABELS, HR_SYSTEM_LABELS,
  IDENTITY_PROVIDER_LABELS, MARKET_LABELS, PROFILE_STEPS, suggestedConnectors, suggestedFrameworks,
} from "../program-profile/options";
import {
  EMPTY_ANSWERS, programProfileKeys, programProfileQuery, saveProgramProfile, type ProgramAnswers,
} from "../program-profile/transport";
import { workspaceHref } from "../routes/paths";
import {
  LOGO_ACCEPT, LOGO_MAX_BYTES, saveWorkspaceWebsite, uploadWorkspaceLogo, websiteProblem, workspaceBrandKeys,
  workspaceBrandQuery, logoSource,
} from "../settings/workspaceBrand";
import { setMyName } from "../settings/myName";
import { renameWorkspace, workspaceNameProblem } from "../settings/workspaceName";
import { apiErrorCode, isAuthError, isExampleReadOnlyError } from "../shared/apiError";
import { focusFirstInvalidNextFrame } from "../shared/formFocus";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { ActionLink, Actions } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import {
  CompanyCard, FoundTag, HiddenFileInput, LogoTile, NextSteps, OnboardingFooter, OnboardingFrame, OnboardingNote,
  OnboardingProgress, OnboardingStep, OptionCard, OptionGrid, OptionGroup, PillQuestion, PreviewAvatar, PreviewMarks,
  PreviewRow, ReadingCard, WorkspacePreview,
} from "../ui/onboarding";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Notice } from "../ui/states";
import { sessionNamesKeys, useSessionNames, type SessionNames } from "../workspace-session/sessionNames";
import { ProgramStep, useProgramStart } from "./ProgramStep";
import { createProgram, ledgerPicks, NO_PICKS, PROGRAM_GROUPS, type ProgramPicks } from "./programStart";
import { UnusedFeatures } from "./UnusedFeatures";
import { readWebsiteProfile, websiteAddress, websiteHost } from "./websiteProfile";

const TOOLS_STEP = 3;
const PROGRAM_STEP = 4;
const TEAM_STEP = 5;
const STEP_COUNT = 6;
const DONE = STEP_COUNT;
const SHOWN_FRAMEWORKS = 6;
/** The last page names the leftovers of an earlier try up to this many in a group, and counts more. */
const LEFTOVERS_NAMED = 3;
const LOGO_TYPES = ["image/png", "image/jpeg", "image/webp"];
const ADMIN_PRESETS: readonly MemberPreset[] = ["administrator"];
const CONTRIBUTOR_PRESETS: readonly MemberPreset[] = ["contributor"];

const TOOL_GROUPS = [
  ["identityProviders", IDENTITY_PROVIDER_LABELS],
  ["cloudProviders", CLOUD_PROVIDER_LABELS],
  ["codeHosts", CODE_HOST_LABELS],
  ["hrSystems", HR_SYSTEM_LABELS],
  ["deviceManagement", DEVICE_MANAGEMENT_LABELS],
] as const;

type ToolGroup = (typeof TOOL_GROUPS)[number][0];
type Problem = "invalid" | "refused" | "unreachable" | "failed";

function initials(name: string) {
  const words = name.trim().split(/\s+/).filter(Boolean);
  return ((words[0]?.[0] ?? "") + (words.length > 1 ? words[words.length - 1]?.[0] ?? "" : "")).toUpperCase() || "?";
}

function toggled<K>(list: readonly K[], key: K): K[] {
  return list.includes(key) ? list.filter((item) => item !== key) : [...list, key];
}

/** The key the suggestion reasons are filed under: a family's own id, or a pack's framework. */
function reasonKey(entry: FrameworkEntry) {
  return entry.kind === "family" ? entry.family.id : entry.pack.framework;
}

/** The pack that turning the entry on activates: a family's required part, or the pack itself. */
function activationPack(entry: FrameworkEntry): PackSummary | undefined {
  return entry.kind === "family" ? entry.base : entry.pack;
}

/**
 * The first sign-in flow (DESIGN.md pattern 3, multi-step setup and first run): the workspace's administrator gives
 * the company's website, the server suggests a name, logo and markets from its home page, and five short steps
 * settle the company, its frameworks, its tools, the drafts its program starts with and its first teammates, with
 * the workspace taking shape beside them. Every suggestion is shown to be changed. Nothing is saved before Finish: then the name, website and logo,
 * the frameworks, the company profile, the drafts and the invitations are written through the routes each already has, in an
 * order that can be picked up again after a failure. Leaving early saves nothing. Home offers the flow again, also when
 * the page closed before Finish was through: the answers are saved by then, and only what is missing is offered.
 */
export default function FirstSignIn({ access, onNavigate, onClose }: {
  access: WorkspaceAccess;
  /** Turns same-origin link clicks into router navigations, as the shell does. */
  onNavigate: (event: MouseEvent) => void;
  /** Leaves the flow for Home. */
  onClose: () => void;
}) {
  const { t, i18n } = useTranslation("onboarding");
  const queryClient = useQueryClient();
  const names = useSessionNames(access);
  const brand = useQuery(workspaceBrandQuery(access));
  const profile = useQuery(programProfileQuery(access));
  const packs = useQuery(packsQuery(access));
  const emailAvailable = useInvitationEmailAvailable(access);

  const [step, setStep] = useState(0);
  const [address, setAddress] = useState<string>();
  const [website, setWebsite] = useState<string | null>(null);
  const [problem, setProblem] = useState<Problem>();
  const [name, setName] = useState<string>();
  const [nameProblem, setNameProblem] = useState(false);
  // A member an operator created on the host has no name yet: the flow asks for it with the company's.
  const [asksOwnName] = useState(!names.displayName);
  const [ownName, setOwnName] = useState("");
  const [ownNameProblem, setOwnNameProblem] = useState(false);
  const [description, setDescription] = useState<string>();
  const [logo, setLogo] = useState<{ file: File; url: string }>();
  const [logoProblem, setLogoProblem] = useState(false);
  const [found, setFound] = useState({ name: false, markets: false, read: false });
  const [draftAnswers, setDraftAnswers] = useState<ProgramAnswers>();
  const [chosen, setChosen] = useState<string[]>();
  const [showAll, setShowAll] = useState(false);
  const [people, setPeople] = useState("");
  const [asAdministrator, setAsAdministrator] = useState(false);
  const [outcomes, setOutcomes] = useState<BulkInviteOutcome[] | null>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const logoUrl = useRef<string | undefined>(undefined);
  // What Finish already wrote, so a retry after a failure writes only the rest.
  const written = useRef(new Map<string, string>());
  const requestIds = useRef(new Map<string, string>());
  const invited = useRef(new Map<string, BulkInviteOutcome>());

  useEffect(() => {
    markFirstRunOpened(access);
  }, [access]);
  useEffect(() => () => {
    if (logoUrl.current) URL.revokeObjectURL(logoUrl.current);
  }, []);
  const shown = useRef(step);
  useEffect(() => {
    if (shown.current === step) return;
    shown.current = step;
    titleRef.current?.focus();
  }, [step]);

  const answers = draftAnswers ?? profile.data?.answers ?? EMPTY_ANSWERS;
  const change = (patch: Partial<ProgramAnswers>) => {
    setDraftAnswers({ ...answers, ...patch });
    start.release();
  };
  const shownAddress = address ?? websiteHost(brand.data?.website ?? "");
  const shownName = name ?? names.workspaceName ?? "";
  const savedLogo = brand.data ? logoSource(brand.data) : undefined;
  const logoSrc = logo?.url ?? savedLogo;
  const host = website ? websiteHost(website) : "";

  const entries = useMemo(() => frameworkEntries(packs.data ?? []).filter((entry) =>
    entry.kind === "family" || isEntryActive(entry) || (entry.pack.origin === "shipped" && !entry.pack.superseded)), [packs.data]);
  const suggested = useMemo(() => new Set(suggestedFrameworks(answers).map((entry) => entry.framework)), [answers]);
  const isSuggested = (entry: FrameworkEntry) => suggested.has(activationPack(entry)?.framework ?? "");
  const ordered = [...entries].sort((a, b) => Number(isSuggested(b)) - Number(isSuggested(a)));
  const selected = chosen ?? ordered.filter((entry) => isSuggested(entry) && !isEntryActive(entry)).map((entry) => entry.key);
  const picked = ordered.filter((entry) => isEntryActive(entry) || selected.includes(entry.key));
  const suggestedCount = ordered.filter(isSuggested).length;
  const tools = useMemo(() => suggestedConnectors(answers), [answers]);
  const pickedKeys = picked.map((entry) => entry.key).join();
  const pickedPacks = useMemo(() => picked
    .flatMap((entry) => (entry.kind === "family" && entry.active.length ? entry.active.map(({ pack }) => pack) : [activationPack(entry)]))
    .filter((pack): pack is PackSummary => pack?.origin === "shipped"), [pickedKeys, packs.data]);
  const start = useProgramStart({ access, isEnabled: step >= TOOLS_STEP, packs: pickedPacks, answers, tools });
  const [created, setCreated] = useState<ProgramPicks>(NO_PICKS);
  // Added by a try that failed, then no longer picked: still in the registers, so the last page names them.
  const [leftovers, setLeftovers] = useState<ProgramPicks>(NO_PICKS);
  const invitation = useMemo(() => readInvitationList(people), [people]);

  function takeLogo(file: File) {
    if (!LOGO_TYPES.includes(file.type) || file.size > LOGO_MAX_BYTES) {
      setLogoProblem(true);
      return;
    }
    if (logoUrl.current) URL.revokeObjectURL(logoUrl.current);
    const url = URL.createObjectURL(file);
    logoUrl.current = url;
    setLogo({ file, url });
    setLogoProblem(false);
    written.current.delete("logo");
  }

  const read = useMutation({
    mutationFn: (target: string) => readWebsiteProfile(target, withRequestTimeout(undefined, 20_000)),
    onSuccess: (result, target) => {
      if ("problem" in result) {
        setProblem(result.problem);
        return;
      }
      const { suggestions } = result;
      setWebsite(target);
      if (suggestions.name && !(name ?? names.workspaceName)) setName(suggestions.name);
      setDescription(suggestions.description ?? undefined);
      if (suggestions.logo && !logo && !savedLogo) takeLogo(suggestions.logo);
      const markets = suggestions.markets.filter((market) => !answers.markets.includes(market));
      if (markets.length) change({ markets: [...answers.markets, ...markets] });
      setFound({ name: Boolean(suggestions.name) && !(name ?? names.workspaceName), markets: markets.length > 0, read: true });
      setStep(1);
    },
    onError: (error) => {
      if (!isAuthError(error)) setProblem("failed");
    },
  });

  function submitWebsite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (read.isPending) return;
    const target = websiteAddress(shownAddress);
    if (!target || websiteProblem(target)) {
      setProblem("invalid");
      focusFirstInvalidNextFrame(event.currentTarget);
      return;
    }
    setProblem(undefined);
    read.mutate(target);
  }

  function withoutWebsite() {
    const target = websiteAddress(shownAddress);
    setWebsite(problem === "unreachable" && target && !websiteProblem(target) ? target : null);
    setProblem(undefined);
    setStep(1);
  }

  const finish = useMutation({
    mutationFn: async () => {
      markSetupFinishing(access);
      const once = async (key: string, content: string, write: () => Promise<void>) => {
        if (written.current.get(key) === content) return;
        written.current.delete(key);
        await write();
        written.current.set(key, content);
      };
      const signal = () => withRequestTimeout();
      const trimmed = shownName.trim();
      if (trimmed && trimmed !== (names.workspaceName ?? "")) {
        await once("name", trimmed, async () => {
          const saved = await renameWorkspace(access, trimmed, signal());
          queryClient.setQueryData<SessionNames>(sessionNamesKeys.all(access), (current) => ({ ...current, workspaceName: saved }));
        });
      }
      const mine = ownName.trim();
      if (asksOwnName && mine) {
        await once("me", mine, async () => {
          const saved = await setMyName(access, mine, signal());
          queryClient.setQueryData<SessionNames>(sessionNamesKeys.all(access), (current) => ({ ...current, displayName: saved }));
        });
      }
      if (website && website !== brand.data?.website) {
        await once("website", website, async () => {
          queryClient.setQueryData(workspaceBrandKeys.read(access), await saveWorkspaceWebsite(access, website, signal()));
        });
      }
      if (logo) {
        await once("logo", logo.url, async () => {
          queryClient.setQueryData(workspaceBrandKeys.read(access), await uploadWorkspaceLogo(access, logo.file, signal()));
        });
      }
      const activate = ordered.filter((entry) => selected.includes(entry.key) && !isEntryActive(entry))
        .flatMap((entry) => activationPack(entry) ?? []);
      if (activate.length) {
        await once("frameworks", activate.map((pack) => pack.framework).join(","), async () => {
          try {
            await activatePacks(access, activate, requestIds.current, signal());
          } finally {
            await Promise.all([
              queryClient.invalidateQueries({ queryKey: packKeys.list(access) }),
              queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true }),
            ]);
          }
        });
      }
      // Named by the answers, so that an answer corrected after a failed Finish is saved as well.
      await once("profile", JSON.stringify(answers), async () => {
        let revision = (await queryClient.fetchQuery({ ...programProfileQuery(access), staleTime: Infinity }))?.revision ?? 0;
        try {
          for (const profileStep of PROFILE_STEPS) {
            const saved = await saveProgramProfile(access, revision, profileStep, answers, signal());
            revision = saved.revision;
            queryClient.setQueryData(programProfileKeys.read(access), saved);
          }
        } catch (error) {
          // Someone else saved the profile meanwhile: the next try starts from what is saved now.
          if (apiErrorCode(error) === "revision_changed") await queryClient.invalidateQueries({ queryKey: programProfileKeys.read(access), exact: true, refetchType: "none" });
          throw error;
        }
      });
      const added = ledgerPicks(start.ledger);
      if (PROGRAM_GROUPS.some((group) => start.picks[group].length > 0 || added[group].length > 0)) {
        start.keep();
        await once("program", JSON.stringify([start.picks, answers, trimmed]), async () => {
          try {
            const left = await createProgram(access, queryClient, {
              picks: start.picks, ledger: start.ledger, packs: pickedPacks, templates: start.templates, vendors: start.vendors, answers,
              workspaceName: trimmed, language: start.language,
              requestIdFor: (content) => {
                const id = requestIds.current.get(content) ?? createRequestId();
                requestIds.current.set(content, id);
                return id;
              },
            });
            setLeftovers(left);
          } finally {
            start.settle();
            void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
          }
        });
        setCreated(start.picks);
      }
      const presets = asAdministrator ? ADMIN_PRESETS : CONTRIBUTOR_PRESETS;
      for (const person of invitation.people) {
        const key = person.email.toLowerCase();
        if (invited.current.has(key)) continue;
        invited.current.set(key, await invite(person, presets));
      }
      if (invited.current.size) await queryClient.invalidateQueries({ queryKey: memberKeys.all(access) });
      return [...invited.current.values()];
    },
    onSuccess: (results) => {
      hideFirstRun(access);
      setStep(DONE);
      if (results.some((outcome) => outcome.kind === "link" || outcome.kind === "failed")) setOutcomes(results);
    },
  });

  /** Adds one person and sends their sign-in link where the server can. A refusal of one person does not stop the rest. */
  async function invite(person: InvitedPerson, presets: readonly MemberPreset[]): Promise<BulkInviteOutcome> {
    const key = person.email.toLowerCase();
    const requestId = requestIds.current.get(key) ?? createRequestId();
    requestIds.current.set(key, requestId);
    let code;
    try {
      const added = await addMember(access, {
        displayName: person.name, contactEmail: person.email, role: "operator", presets: [...presets], oidcSubject: null,
      }, requestId, withRequestTimeout());
      code = added.accessCode;
    } catch (error) {
      if (isAuthError(error) || isExampleReadOnlyError(error)) throw error;
      return { person, kind: "failed", messageKey: apiErrorCode(error) === "member_exists" ? "members.refusal.member_exists" : "members.saveFailed" };
    }
    if (!code) return { person, kind: "added" };
    if (!emailAvailable) return { person, kind: "link", code };
    try {
      await sendInvitationEmail(code.code);
      return { person, kind: "emailed" };
    } catch (error) {
      return { person, kind: "link", code, emailFailureKey: bulkInvitationEmailFailureKey(error) };
    }
  }

  function next() {
    setStep(step + 1);
  }

  /** Also after a failed read, so that drafts that load later are not created unseen. */
  function withoutDrafts() {
    start.clear();
    next();
  }

  function submitCompany(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const company = Boolean(workspaceNameProblem(shownName));
    const own = asksOwnName && Boolean(workspaceNameProblem(ownName));
    setNameProblem(company);
    setOwnNameProblem(own);
    if (company || own) focusFirstInvalidNextFrame(event.currentTarget);
    else next();
  }

  const busy = finish.isPending;
  const progress = step < DONE
    ? <OnboardingProgress step={step} total={STEP_COUNT} label={t("progress")} text={t("stepOf", { step: step + 1, total: STEP_COUNT })} />
    : undefined;
  const back = step > 0 && step < DONE
    ? <BackLink label={t("back")} variant="secondary" isDisabled={busy} onClick={() => setStep(step - 1)} />
    : undefined;
  const fallbackInitial = initials(shownName || host);
  const logoTile = (size?: "sm" | "lg") => <LogoTile src={logoSrc} fallback={fallbackInitial} size={size} />;

  // The forms carry keys: reused, a pressed button would turn into the next step's submit button and send that step too.
  let content;
  if (step === 0) {
    const refused = problem === "refused";
    content = (
      <form key="website" noValidate onSubmit={submitWebsite}>
        <OnboardingStep title={t("website.title")} titleRef={titleRef}>
          <TextInput label={t("website.label")} type="text" inputMode="url" enterKeyHint="go" autoComplete="url"
            placeholder={t("website.placeholder")} value={shownAddress} isDisabled={read.isPending}
            status={problem === "invalid" ? { type: "error", message: t("website.invalid") } : undefined}
            onChange={(value) => { setAddress(value); if (problem === "invalid") setProblem(undefined); }} />
          {read.isPending && (
            <ReadingCard spinner={<Spinner size="sm" />} title={t("website.readingTitle", { host: websiteHost(websiteAddress(shownAddress)) })}
              detail={t("website.readingDetail")} />
          )}
          {!read.isPending && problem && problem !== "invalid" && (
            <Notice status={problem === "failed" ? "error" : "warning"}
              title={t(refused ? "website.refusedTitle" : problem === "failed" ? "website.failed" : "website.unreachableTitle")}
              description={problem === "failed" ? undefined : t(refused ? "website.refused" : "website.unreachable")} />
          )}
          {!read.isPending && !problem && <OnboardingNote>{t("website.help")}</OnboardingNote>}
        </OnboardingStep>
        <OnboardingFooter>
          {problem && problem !== "invalid"
            ? <Button label={t("website.without")} variant="ghost" isDisabled={read.isPending} onClick={withoutWebsite} />
            : <Button label={t("website.none")} variant="ghost" isDisabled={read.isPending} onClick={withoutWebsite} />}
          <Button type="submit" variant="primary" isDisabled={read.isPending}
            label={read.isPending ? t("website.reading") : problem && problem !== "invalid" ? t("website.tryAgain") : t("website.read")} />
        </OnboardingFooter>
      </form>
    );
  } else if (step === 1) {
    content = (
      <form key="company" noValidate onSubmit={submitCompany}>
        <OnboardingStep title={t(found.read ? "company.titleFound" : "company.title")} titleRef={titleRef}
          lede={found.read ? t("company.ledeFound", { host }) : t("company.lede")}>
          <CompanyCard logo={logoTile()} name={shownName.trim() || t("company.namePlaceholder")} address={host || undefined}
            description={description}
            action={<Button label={t(logoSrc ? "company.changeLogo" : "company.addLogo")} variant="secondary" onClick={() => fileRef.current?.click()} />} />
          <HiddenFileInput inputRef={fileRef} accept={LOGO_ACCEPT} onFile={takeLogo} />
          {logoProblem && <Notice status="error" title={t("company.logoProblem")} />}
          <TextInput label={t("company.name")} type="text" isRequired autoComplete="organization" value={shownName}
            status={nameProblem ? { type: "error", message: t("company.nameMissing") } : undefined}
            onChange={(value) => { setName(value); setNameProblem(false); setFound((current) => ({ ...current, name: false })); }} />
          {asksOwnName && (
            <TextInput label={t("company.yourName")} type="text" isRequired autoComplete="name" value={ownName}
              status={ownNameProblem ? { type: "error", message: t("company.yourNameMissing") } : undefined}
              onChange={(value) => { setOwnName(value); setOwnNameProblem(false); }} />
          )}
          <PillQuestion label={t("company.markets")} tag={found.markets ? <FoundTag>{t("fromWebsite")}</FoundTag> : undefined}
            options={(Object.keys(MARKET_LABELS) as ProgramAnswers["markets"]).map((key) => ({ key, label: t(`company.market.${key}`) }))}
            value={answers.markets}
            onToggle={(key) => { change({ markets: toggled(answers.markets, key) }); setChosen(undefined); }} />
          <PillQuestion label={t("company.headcount")}
            options={(Object.keys(HEADCOUNT_LABELS) as NonNullable<ProgramAnswers["headcount"]>[]).map((key) => ({ key, label: t(`company.size.${key}`) }))}
            value={answers.headcount ? [answers.headcount] : []}
            onToggle={(key) => { change({ headcount: answers.headcount === key ? null : key }); setChosen(undefined); }} />
          <PillQuestion label={t("company.dataKinds")}
            options={(Object.keys(DATA_KIND_LABELS) as ProgramAnswers["dataKinds"]).map((key) => ({ key, label: t(`company.data.${key}`) }))}
            value={answers.dataKinds}
            onToggle={(key) => { change({ dataKinds: toggled(answers.dataKinds, key) }); setChosen(undefined); }} />
        </OnboardingStep>
        <OnboardingFooter start={back}><Button type="submit" label={t("continue")} variant="primary" /></OnboardingFooter>
      </form>
    );
  } else if (step === 2) {
    const listed = showAll ? ordered : ordered.slice(0, Math.max(SHOWN_FRAMEWORKS, suggestedCount));
    content = (
      <>
        <OnboardingStep title={t("frameworks.title")} titleRef={titleRef} lede={t("frameworks.lede", { count: suggestedCount })}>
          {packs.isError && !packs.data ? (
            <Notice status="error" title={t("frameworks.failed")}
              action={<Button label={t("frameworks.retry")} variant="secondary" onClick={() => void packs.refetch()} />} />
          ) : !packs.data ? (
            <OnboardingNote>{t("frameworks.loading")}</OnboardingNote>
          ) : (
            <>
              <OptionGrid label={t("frameworks.list")}>
                {listed.map((entry) => {
                  const active = isEntryActive(entry);
                  const reason = `frameworks.reason.${reasonKey(entry)}`;
                  return (
                    <OptionCard key={entry.key} isSelected={active || selected.includes(entry.key)} isDisabled={active}
                      mark={<Mark kind="framework" id={entryPack(entry)?.framework ?? ""} inline>{entryName(entry)}</Mark>}
                      supporting={active ? t("frameworks.active") : isSuggested(entry) && i18n.exists(reason, { ns: "onboarding" }) ? t(reason) : undefined}
                      onToggle={() => { setChosen(toggled(selected, entry.key)); start.release(); }} />
                  );
                })}
              </OptionGrid>
              {!showAll && listed.length < ordered.length && (
                <Actions><Button label={t("frameworks.showAll", { count: ordered.length })} variant="ghost" onClick={() => setShowAll(true)} /></Actions>
              )}
            </>
          )}
        </OnboardingStep>
        <OnboardingFooter start={back}><Button label={t("continue")} variant="primary" onClick={next} /></OnboardingFooter>
      </>
    );
  } else if (step === 3) {
    content = (
      <>
        <OnboardingStep title={t("tools.title")} titleRef={titleRef} lede={t("tools.lede")}>
          {TOOL_GROUPS.map(([group, labels]) => {
            const value = answers[group] as readonly string[];
            return (
              <OptionGroup key={group} title={t(`tools.${group}`)}>
                {Object.entries(labels).filter(([key]) => key !== "other").map(([key, label]) => (
                  <OptionCard key={key} isCompact isSelected={value.includes(key)}
                    mark={<Mark kind="connector" id={key} inline>{label}</Mark>}
                    onToggle={() => change({ [group]: toggled(value, key) } as Pick<ProgramAnswers, ToolGroup>)} />
                ))}
              </OptionGroup>
            );
          })}
        </OnboardingStep>
        <OnboardingFooter start={back}><Button label={t("continue")} variant="primary" onClick={next} /></OnboardingFooter>
      </>
    );
  } else if (step === PROGRAM_STEP) {
    const offersDrafts = !start.isFailed && (!start.isReady || start.hasChoices);
    content = (
      <>
        <OnboardingStep title={t("start.title")} titleRef={titleRef} lede={offersDrafts ? t("start.lede") : undefined}>
          <ProgramStep start={start} onRetry={() => { start.retry(); titleRef.current?.focus(); }} />
          {offersDrafts && (
            <Actions><Button label={t("start.without")} variant="ghost" onClick={withoutDrafts} /></Actions>
          )}
        </OnboardingStep>
        <OnboardingFooter start={back}>
          {start.isFailed
            ? <Button label={t("start.without")} variant="primary" onClick={withoutDrafts} />
            : <Button label={t("continue")} variant="primary" isDisabled={!start.isReady} onClick={next} />}
        </OnboardingFooter>
      </>
    );
  } else if (step === TEAM_STEP) {
    const failed = finish.isError && !isAuthError(finish.error);
    content = (
      <form noValidate onSubmit={(event) => { event.preventDefault(); if (!busy) finish.mutate(); }}>
        <OnboardingStep title={t("team.title")} titleRef={titleRef} lede={t("team.lede")}>
          <TextArea label={t("team.label")} labelTooltip={t("team.help")} isOptional rows={4} value={people} isDisabled={busy}
            onChange={setPeople} />
          {invitation.skipped.length > 0 && <OnboardingNote>{t("team.skipped", { count: invitation.skipped.length })}</OnboardingNote>}
          <PillQuestion label={t("team.role")}
            options={[{ key: "contributor", label: t("team.contributor") }, { key: "administrator", label: t("team.administrator") }]}
            value={[asAdministrator ? "administrator" : "contributor"]}
            onToggle={(key) => setAsAdministrator(key === "administrator")} />
          {asAdministrator && <OnboardingNote>{t("team.administratorAlone")}</OnboardingNote>}
          <OnboardingNote>{t(emailAvailable ? "team.emailed" : isLocalAddress() ? "team.localLinks" : "team.links")}</OnboardingNote>
          {failed && (
            <Notice status="error" title={t("saving.failed")}
              description={t(isExampleReadOnlyError(finish.error) ? "saving.readOnly" : "saving.failedDetail")} />
          )}
        </OnboardingStep>
        <OnboardingFooter start={back}>
          <Button type="submit" variant="primary" isLoading={busy}
            label={failed ? t("saving.retry") : invitation.people.length ? t("team.finish") : t("team.skip")} />
        </OnboardingFooter>
      </form>
    );
  } else {
    const first = tools.find((provider) => providerDisplay[provider].setup.href && canOpenProviderSetup(access, provider));
    const firstHref = first ? providerDisplay[first].setup.href : null;
    const left = PROGRAM_GROUPS.filter((group) => leftovers[group].length > 0).map((group) => {
      const ids = leftovers[group];
      // A vendor of a tool that is no longer picked is not among the step's choices.
      const nameOf = (id: string) => start.choices[group].find((choice) => choice.id === id)?.label ?? start.vendors.find((vendor) => vendor.id === id)?.name ?? id;
      const named = group === "controls" || ids.length > LEFTOVERS_NAMED ? String(ids.length)
        : new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(ids.map(nameOf));
      return `${t(`start.${group}`)}: ${named}`;
    });
    content = (
      <>
        <OnboardingStep title={t("done.title", { name: shownName.trim() || t("company.namePlaceholder") })} titleRef={titleRef} lede={t("done.lede")}>
          {left.length > 0 && <Notice status="info" title={t("done.leftovers")} description={`${left.join(" · ")}. ${t("done.leftoversDetail")}`} />}
          <NextSteps label={t("done.next")} items={[
            first && firstHref
              ? { key: "connect", lead: t("done.connect", { name: providerDisplay[first].label }), supporting: t("done.connectDetail"), action: <ActionLink href={firstHref} label={t("done.connectAction")} /> }
              : { key: "connect", lead: t("done.connectors"), supporting: t("done.connectorsDetail"), action: <ActionLink href={workspaceHref("connectors")} label={t("done.connectAction")} /> },
            created.risks.length > 0 || start.held.risks
              ? { key: "risks", lead: t("done.risks"), supporting: t("done.risksDetail"), action: <ActionLink href={workspaceHref("risk-register")} label={t("done.controlsAction")} /> }
              : created.controls.length === 0 && !start.held.controls
                ? { key: "controls", lead: t("done.controls"), supporting: t("done.controlsDetail"), action: <ActionLink href={workspaceHref("controls", { starter: "frameworks" })} label={t("done.controlsAction")} /> }
                : { key: "controls", lead: t("done.ownControls"), supporting: t("done.ownControlsDetail"), action: <ActionLink href={workspaceHref("controls")} label={t("done.controlsAction")} /> },
            created.policies.length > 0 || start.held.policies
              ? { key: "policies", lead: t("done.drafts"), supporting: t("done.draftsDetail"), action: <ActionLink href={workspaceHref("policies")} label={t("done.policiesAction")} /> }
              : { key: "policies", lead: t("done.policies"), supporting: t("done.policiesDetail"), action: <ActionLink href={workspaceHref("policies")} label={t("done.policiesAction")} /> },
          ]} />
          {picked.length > 0 && <UnusedFeatures access={access} answers={answers} />}
        </OnboardingStep>
        <OnboardingFooter start={<Button label={t("done.open")} variant="primary" onClick={onClose} />}>{null}</OnboardingFooter>
      </>
    );
  }

  const me = names.displayName ?? "";
  const previewed = PROGRAM_GROUPS.filter((group) => start.picks[group].length > 0);
  const preview = (
    <WorkspacePreview
      isReading={read.isPending}
      logo={logoTile("sm")}
      name={step >= 1 ? shownName.trim() || undefined : undefined}
      navigation={(["home", "myWork", "frameworks", "controls", "policies", "evidence", "connectors", "people"] as const).map((key) => t(`preview.${key}`))}
      title={t("preview.home")}
      caption={t("preview.caption")}
      frameworks={{
        title: t("preview.frameworks"),
        isLive: step === 2,
        content: step >= 2 && picked.length > 0 ? picked.map((entry) => (
          <PreviewRow key={entry.key} count={t("frameworks.requirements", { count: activationPack(entry)?.requirementCount ?? 0 })}>
            <Mark kind="framework" id={entryPack(entry)?.framework ?? ""}>{entryName(entry)}</Mark>
          </PreviewRow>
        )) : undefined,
      }}
      connectors={{
        title: t("preview.connectors"),
        isLive: step === 3,
        content: step >= 3 && tools.length > 0 ? (
          <PreviewMarks>
            {tools.map((provider: ConnectorProvider) => <Mark key={provider} kind="connector" id={provider} size="lg">{null}</Mark>)}
          </PreviewMarks>
        ) : undefined,
      }}
      people={{
        title: t("preview.people"),
        isLive: step === TEAM_STEP,
        content: step >= TEAM_STEP ? (
          <PreviewMarks>
            <PreviewAvatar initials={initials(me)} />
            {invitation.people.slice(0, 6).map((person) => <PreviewAvatar key={person.email} initials={initials(person.name)} isPending={step < DONE} />)}
          </PreviewMarks>
        ) : undefined,
      }}
      controls={{
        title: t(step >= PROGRAM_STEP && previewed.length ? "preview.program" : "preview.controls"),
        isLive: step === PROGRAM_STEP,
        content: step >= PROGRAM_STEP && previewed.length
          ? previewed.map((group) => <PreviewRow key={group} count={String(start.picks[group].length)}>{t(`start.${group}`)}</PreviewRow>)
          : step === DONE ? <PreviewRow>{t("preview.controlsReady")}</PreviewRow> : undefined,
      }}
    />
  );

  return (
    <OnboardingFrame productName={t("product")} progress={progress} preview={preview} onClick={onNavigate}
      exit={step < DONE ? <Button label={t("exit")} variant="ghost" isDisabled={busy} onClick={onClose} /> : undefined}>
      {content}
      <OverlayPresence value={outcomes}>
        {(shownOutcomes) => <BulkInviteResultsDialog outcomes={shownOutcomes} onClose={() => setOutcomes(null)} />}
      </OverlayPresence>
    </OnboardingFrame>
  );
}
