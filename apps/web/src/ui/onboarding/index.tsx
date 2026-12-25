import { useId, type ReactNode, type Ref } from "react";
import { WorkspaceBrandMark } from "../layout/BrandMark";
import { Page } from "../layout/Page";
import "./onboarding.css";

/**
 * The first sign-in flow's frame (DESIGN.md pattern 3, multi-step setup and first run): one question at a time on
 * the start side, the workspace taking shape on the end side. Below 1024 px the preview goes and the questions
 * take the page; below 640 px the footer stays in reach at the bottom.
 */
export function OnboardingFrame({ productName, progress, exit, preview, onClick, children }: {
  productName: string;
  /** The step bars, or nothing once the flow is done. */
  progress?: ReactNode;
  /** The way out, at the end of the top bar. */
  exit?: ReactNode;
  preview: ReactNode;
  onClick?: (event: React.MouseEvent) => void;
  children: ReactNode;
}) {
  return (
    <div className="oc-ob" onClick={onClick}>
      <Page type="setup">
        <header className="oc-ob-top">
          <span className="oc-ob-brand"><WorkspaceBrandMark /><span>{productName}</span></span>
          <span>{progress}</span>
          <span>{exit}</span>
        </header>
        {children}
      </Page>
      {preview}
    </div>
  );
}

export function OnboardingProgress({ step, total, label, text }: { step: number; total: number; label: string; text: string }) {
  return (
    <span className="oc-ob-progress" role="group" aria-label={label}>
      <span className="oc-ob-bars" aria-hidden="true">
        {Array.from({ length: total }, (_, index) => <i key={index} data-on={index <= step || undefined} />)}
      </span>
      <span className="oc-ob-sub">{text}</span>
    </span>
  );
}

/** One step: its question as the page's heading, one line under it, then the answers. */
export function OnboardingStep({ title, titleRef, lede, children }: {
  title: string;
  titleRef?: Ref<HTMLHeadingElement>;
  lede?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="oc-ob-body">
      <h1 className="oc-ob-title" ref={titleRef} tabIndex={-1}>{title}</h1>
      {lede && <p className="oc-ob-lede">{lede}</p>}
      <div className="oc-ob-stack">{children}</div>
    </div>
  );
}

export function OnboardingFooter({ start, children }: { start?: ReactNode; children: ReactNode }) {
  return (
    <div className="oc-ob-footer">
      {start}
      <span className="oc-ob-footer-end">{children}</span>
    </div>
  );
}

export function OnboardingNote({ children }: { children: ReactNode }) {
  return <span className="oc-ob-sub">{children}</span>;
}

/** Marks a value the flow filled in for the person to check. */
export function FoundTag({ children }: { children: ReactNode }) {
  return <span className="oc-ob-found">{children}</span>;
}

/** A question answered with pills: one of them, or any number. */
export function PillQuestion<K extends string>({ label, tag, options, value, onToggle }: {
  label: string;
  tag?: ReactNode;
  options: readonly { key: K; label: string }[];
  value: readonly K[];
  onToggle: (key: K) => void;
}) {
  return (
    <fieldset className="oc-ob-question">
      <legend>{label}{tag}</legend>
      <span className="oc-ob-pills">
        {options.map((option) => (
          <button key={option.key} type="button" className="oc-ob-pill" aria-pressed={value.includes(option.key)}
            onClick={() => onToggle(option.key)}>
            {option.label}
          </button>
        ))}
      </span>
    </fieldset>
  );
}

function Check() {
  return (
    <span className="oc-ob-check" aria-hidden="true">
      <svg width="12" height="12" viewBox="0 0 16 16" fill="none">
        <path d="M3.25 8.5L6.25 11.5L12.75 4.75" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  );
}

export function OptionGrid({ label, children }: { label: string; children: ReactNode }) {
  return <div className="oc-ob-options" role="group" aria-label={label}>{children}</div>;
}

export function OptionGroup({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="oc-ob-group">
      <h2 className="oc-ob-group-title">{title}</h2>
      <OptionGrid label={title}>{children}</OptionGrid>
    </div>
  );
}

/** A choice that is on or off: its mark and name, one line on why, and its tick. */
export function OptionCard({ mark, supporting, isSelected, isDisabled, isCompact, onToggle }: {
  /** The option's `Mark`, with its name as the mark's text. */
  mark: ReactNode;
  supporting?: ReactNode;
  isSelected: boolean;
  isDisabled?: boolean;
  isCompact?: boolean;
  onToggle: () => void;
}) {
  return (
    <button type="button" className="oc-ob-option" aria-pressed={isSelected} disabled={isDisabled}
      data-compact={isCompact || undefined} onClick={onToggle}>
      <span className="oc-ob-option-text">
        <span className="oc-ob-option-lead">{mark}</span>
        {supporting && <span className="oc-ob-sub">{supporting}</span>}
      </span>
      <Check />
    </button>
  );
}

/**
 * One group the flow filled in by itself: its name, one line on what comes in and how much of it is picked, a tick
 * for the whole group, and `Choose`, which unfolds the group's own list under it. The tick shows while anything in
 * the group is picked; assistive technology hears a part of the group as partly pressed, with the count.
 */
export function OptionFold({ title, supporting, count, isSelected, isPartial, onToggle, chooseLabel, isOpen, onOpenChange, children }: {
  title: string;
  supporting: string;
  count: string;
  isSelected: boolean;
  /** Whether some of the group is left out. */
  isPartial?: boolean;
  onToggle: () => void;
  chooseLabel?: string;
  isOpen?: boolean;
  onOpenChange?: (isOpen: boolean) => void;
  /** The group's choices; left out for a group taken whole. */
  children?: ReactNode;
}) {
  const id = useId();
  return (
    <div className="oc-ob-fold" data-on={isSelected || undefined}>
      <button type="button" className="oc-ob-option" aria-pressed={isSelected && isPartial ? "mixed" : isSelected}
        aria-describedby={`${id}-count`} onClick={onToggle}>
        <span className="oc-ob-option-text">
          <span className="oc-ob-option-lead">{title}</span>
          <span className="oc-ob-sub">{supporting}</span>
        </span>
        <Check />
      </button>
      <div className="oc-ob-fold-foot">
        <span className="oc-ob-sub" id={`${id}-count`}>{count}</span>
        {children !== undefined && onOpenChange && (
          <button type="button" className="oc-ob-fold-choose" aria-expanded={isOpen} aria-controls={id}
            aria-label={`${chooseLabel}: ${title}`} onClick={() => onOpenChange(!isOpen)}>
            {chooseLabel}
            <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path d="M4 6.25L8 10.25L12 6.25" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        )}
      </div>
      <div id={id} className="oc-ob-fold-body" data-choices hidden={!isOpen}>{isOpen && children}</div>
    </div>
  );
}

export function LogoTile({ src, fallback, size }: { src?: string; fallback: string; size?: "sm" | "lg" }) {
  return (
    <span className="oc-ob-logo" data-size={size} aria-hidden="true">
      {src ? <img src={src} alt="" /> : fallback}
    </span>
  );
}

/** The company as the flow knows it so far: logo, name, address, and the logo's action. */
export function CompanyCard({ logo, name, address, description, action }: {
  logo: ReactNode;
  name: string;
  address?: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="oc-ob-company">
      {logo}
      <span className="oc-ob-company-text">
        <span className="oc-ob-company-name">{name}</span>
        {address && <span className="oc-ob-sub">{address}</span>}
        {description && <span>{description}</span>}
      </span>
      {action}
    </div>
  );
}

export function ReadingCard({ spinner, title, detail }: { spinner: ReactNode; title: string; detail: string }) {
  return (
    <div className="oc-ob-reading" role="status">
      {spinner}
      <span className="oc-ob-reading-text"><strong>{title}</strong><span className="oc-ob-sub">{detail}</span></span>
    </div>
  );
}

export function NextSteps({ label, items }: { label: string; items: readonly { key: string; lead: string; supporting: string; action: ReactNode }[] }) {
  return (
    <ol className="oc-ob-next" aria-label={label}>
      {items.map((item, index) => (
        <li key={item.key}>
          <span className="oc-ob-num" aria-hidden="true">{index + 1}</span>
          <span className="oc-ob-option-text">
            <span className="oc-ob-option-lead">{item.lead}</span>
            <span className="oc-ob-sub">{item.supporting}</span>
          </span>
          {item.action}
        </li>
      ))}
    </ol>
  );
}

function Skeleton({ width }: { width: 1 | 2 | 3 }) {
  return <span className="oc-ob-skel" data-w={width} />;
}

export type PreviewCard = { title: string; isLive: boolean; content?: ReactNode };

/**
 * The workspace as the answers shape it: its name and logo in the sidebar, and a Home card each for frameworks,
 * connectors, people and controls. A card with no content yet shows placeholder lines. It repeats what the form
 * beside it says, so it is hidden from assistive technology.
 */
export function WorkspacePreview({ logo, name, navigation, title, frameworks, connectors, people, controls, caption, isReading }: {
  logo?: ReactNode;
  name?: string;
  navigation: readonly string[];
  title: string;
  frameworks: PreviewCard;
  connectors: PreviewCard;
  people: PreviewCard;
  controls: PreviewCard;
  caption: string;
  isReading?: boolean;
}) {
  const card = (entry: PreviewCard, lines: readonly (1 | 2 | 3)[]) => (
    <div className="oc-ob-win-card" data-live={entry.isLive || undefined}>
      <div className="oc-ob-win-card-title">{entry.title}</div>
      {entry.content ?? lines.map((width, index) => <Skeleton key={index} width={width} />)}
    </div>
  );
  return (
    <aside className="oc-ob-preview" aria-hidden="true" data-reading={isReading || undefined}>
      <div className="oc-ob-win">
        <div className="oc-ob-win-side">
          <div className="oc-ob-win-ws">
            {name ? logo : <span className="oc-ob-skel" data-sq />}
            {name ? <span className="oc-ob-win-name">{name}</span> : <Skeleton width={2} />}
          </div>
          {navigation.map((item, index) => <span key={item} className="oc-ob-win-nav" data-on={index === 0 || undefined}>{item}</span>)}
        </div>
        <div className="oc-ob-win-main">
          <div className="oc-ob-win-title">{title}</div>
          {card(frameworks, [3, 2, 3])}
          <div className="oc-ob-win-pair">
            {card(connectors, [3, 2])}
            {card(people, [2, 1])}
          </div>
          {card(controls, [2, 1])}
        </div>
      </div>
      <span className="oc-ob-sub">{caption}</span>
    </aside>
  );
}

export function PreviewRow({ children, count }: { children: ReactNode; count?: string }) {
  return <div className="oc-ob-win-row">{children}{count && <span className="oc-ob-win-count">{count}</span>}</div>;
}

export function PreviewMarks({ children }: { children: ReactNode }) {
  return <div className="oc-ob-win-marks">{children}</div>;
}

export function PreviewAvatar({ initials, isPending }: { initials: string; isPending?: boolean }) {
  return <span className="oc-ob-avatar" data-pending={isPending || undefined}>{initials}</span>;
}

export function HiddenFileInput({ inputRef, accept, onFile }: { inputRef: Ref<HTMLInputElement>; accept: string; onFile: (file: File) => void }) {
  return (
    <input ref={inputRef} className="oc-ob-file" type="file" accept={accept} tabIndex={-1} aria-hidden="true"
      onChange={(event) => {
        const file = event.target.files?.[0];
        event.target.value = "";
        if (file) onFile(file);
      }} />
  );
}
