//! The reporting deadlines of each law as data, with the provision every one of them comes from.
//! When a law changes, change its entry here; reports already counted keep the deadline stored with
//! them until somebody saves them again.
//!
//! Sources, read on 23 December 2026:
//! - NIS2: Directive (EU) 2022/2555, Article 23(4). When an entity is "aware": recital 31 of
//!   Implementing Regulation (EU) 2024/2690. National law that transposes the directive may differ.
//! - DORA: Regulation (EU) 2022/2554, Article 19(4), with the time limits of Delegated Regulation
//!   (EU) 2025/301, Article 5.
//!
//! Not counted here, because each depends on facts the incident does not hold: the next working
//! day some financial entities get when a DORA limit ends on a weekend or bank holiday
//! (2025/301, Article 5(4) to (6)), and the reports an authority asks for.

use chrono::{DateTime, Duration, Months, Utc};

use super::types::{AuthorityReport, LimitUnit, ReportLimit, ReportStart, ReportingLaw};

/// Hours before a report's deadline from which it counts as due soon. Reports are due within hours or
/// a few days, so this is a fixed day and not the workspace's setting for the GDPR's 72 hours.
pub const REPORT_DUE_SOON_HOURS: i64 = 24;

/// What one law asks for.
pub struct LawRule {
    pub law: ReportingLaw,
    /// The name of the law, for texts the server writes.
    pub name: &'static str,
    /// The framework pack that shows the workspace works with this law.
    pub framework: &'static str,
    /// The act that sets the deadlines, and where to read it.
    pub act: &'static str,
    pub source_url: &'static str,
    /// Whether the law asks for the reasons when a report is late.
    pub delay_reason_required: bool,
    pub reports: &'static [ReportRule],
}

/// One report of a law, in the order the law asks for them.
pub struct ReportRule {
    pub report: AuthorityReport,
    pub citation: &'static str,
    /// The earliest of these binds. A limit whose start is unknown does not count yet.
    pub limits: &'static [LimitRule],
    /// The limits when the incident affects a trust service.
    pub trust_service_limits: Option<&'static [LimitRule]>,
    /// The limits once a progress report was sent because the incident was still ongoing.
    pub limits_after_progress: Option<&'static [LimitRule]>,
    /// Not every incident needs this report, so it is owed only once somebody records it.
    pub optional: bool,
}

pub struct LimitRule {
    pub limit: ReportLimit,
    /// The limit falls away when this moment came only after it had ended.
    pub unless_later: Option<ReportStart>,
}

const fn hours(from: ReportStart, amount: u32) -> LimitRule {
    LimitRule {
        limit: ReportLimit {
            from,
            amount,
            unit: LimitUnit::Hours,
        },
        unless_later: None,
    }
}

const fn months(from: ReportStart, amount: u32) -> LimitRule {
    LimitRule {
        limit: ReportLimit {
            from,
            amount,
            unit: LimitUnit::Months,
        },
        unless_later: None,
    }
}

const fn report(
    report: AuthorityReport,
    citation: &'static str,
    limits: &'static [LimitRule],
) -> ReportRule {
    ReportRule {
        report,
        citation,
        limits,
        trust_service_limits: None,
        limits_after_progress: None,
        optional: false,
    }
}

pub const LAWS: [LawRule; 2] = [
    LawRule {
        law: ReportingLaw::Nis2,
        name: "NIS2",
        framework: "eu-nis2",
        act: "Directive (EU) 2022/2555",
        source_url: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng",
        delay_reason_required: false,
        reports: &[
            report(
                AuthorityReport::EarlyWarning,
                "Article 23(4)(a)",
                &[hours(ReportStart::Aware, 24)],
            ),
            ReportRule {
                // Article 23(4), second subparagraph: 24 hours for a trust service provider.
                trust_service_limits: Some(&[hours(ReportStart::Aware, 24)]),
                ..report(
                    AuthorityReport::IncidentNotification,
                    "Article 23(4)(b)",
                    &[hours(ReportStart::Aware, 72)],
                )
            },
            ReportRule {
                optional: true,
                ..report(
                    AuthorityReport::ProgressReport,
                    "Article 23(4)(e)",
                    &[months(ReportStart::IncidentNotification, 1)],
                )
            },
            ReportRule {
                // Article 23(4)(e): within one month of handling an incident that was still ongoing.
                limits_after_progress: Some(&[months(ReportStart::Handled, 1)]),
                ..report(
                    AuthorityReport::FinalReport,
                    "Article 23(4)(d)",
                    &[months(ReportStart::IncidentNotification, 1)],
                )
            },
        ],
    },
    LawRule {
        law: ReportingLaw::Dora,
        name: "DORA",
        framework: "eu-dora",
        act: "Delegated Regulation (EU) 2025/301",
        source_url: "https://eur-lex.europa.eu/eli/reg_del/2025/301/oj/eng",
        // Article 5(3): the entity explains the reasons for the delay.
        delay_reason_required: true,
        reports: &[
            report(
                AuthorityReport::InitialNotification,
                "Article 5(1)(a)",
                &[
                    hours(ReportStart::Classified, 4),
                    LimitRule {
                        // Article 5(2): classified as major only after the 24 hours, so four hours
                        // from the classification are what is left.
                        unless_later: Some(ReportStart::Classified),
                        ..hours(ReportStart::Aware, 24)
                    },
                ],
            ),
            report(
                AuthorityReport::IntermediateReport,
                "Article 5(1)(b)",
                &[hours(ReportStart::InitialNotification, 72)],
            ),
            report(
                AuthorityReport::FinalReport,
                "Article 5(1)(c)",
                &[months(ReportStart::IntermediateReport, 1)],
            ),
        ],
    },
];

pub fn rule_of(law: ReportingLaw) -> &'static LawRule {
    match law {
        ReportingLaw::Nis2 => &LAWS[0],
        ReportingLaw::Dora => &LAWS[1],
    }
}

/// The moments known for one law on one incident.
#[derive(Clone, Copy, Debug, Default)]
pub struct Starts {
    pub aware_at: Option<DateTime<Utc>>,
    pub classified_at: Option<DateTime<Utc>>,
    pub handled_at: Option<DateTime<Utc>>,
    pub incident_notification_at: Option<DateTime<Utc>>,
    pub initial_notification_at: Option<DateTime<Utc>>,
    /// The intermediate report, or its latest update.
    pub intermediate_report_at: Option<DateTime<Utc>>,
    pub trust_service: bool,
    pub progress_reported: bool,
}

impl Starts {
    pub fn at(&self, start: ReportStart) -> Option<DateTime<Utc>> {
        match start {
            ReportStart::Aware => self.aware_at,
            ReportStart::Classified => self.classified_at,
            ReportStart::Handled => self.handled_at,
            ReportStart::IncidentNotification => self.incident_notification_at,
            ReportStart::InitialNotification => self.initial_notification_at,
            ReportStart::IntermediateReport => self.intermediate_report_at,
        }
    }
}

impl ReportLimit {
    /// The end of the period, or `None` past the last date the calendar holds. A month ends on the
    /// same day of the next one, or on its last day when it has no such day.
    fn end(self, start: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match self.unit {
            LimitUnit::Hours => start.checked_add_signed(Duration::hours(i64::from(self.amount))),
            LimitUnit::Months => start.checked_add_months(Months::new(self.amount)),
        }
    }
}

impl LimitRule {
    /// Whether the moment that replaces this limit came only after it had ended.
    fn has_lapsed(&self, starts: &Starts) -> bool {
        let end = starts.at(self.limit.from).and_then(|at| self.limit.end(at));
        let later = self.unless_later.and_then(|start| starts.at(start));
        matches!((later, end), (Some(later), Some(end)) if later > end)
    }
}

impl ReportRule {
    fn rules_for(&self, starts: &Starts) -> &'static [LimitRule] {
        if starts.progress_reported
            && let Some(limits) = self.limits_after_progress
        {
            limits
        } else if starts.trust_service
            && let Some(limits) = self.trust_service_limits
        {
            limits
        } else {
            self.limits
        }
    }

    /// The limits that bind this report for an incident with these facts.
    pub fn limits_for(&self, starts: &Starts) -> Vec<ReportLimit> {
        self.rules_for(starts)
            .iter()
            .filter(|rule| !rule.has_lapsed(starts))
            .map(|rule| rule.limit)
            .collect()
    }

    /// The limits that had already ended when a later moment replaced them.
    pub fn lapsed_limits_for(&self, starts: &Starts) -> Vec<ReportLimit> {
        self.rules_for(starts)
            .iter()
            .filter(|rule| rule.has_lapsed(starts))
            .map(|rule| rule.limit)
            .collect()
    }

    /// The deadline, or `None` while the moment it counts from is not known.
    pub fn due_at(&self, starts: &Starts) -> Option<DateTime<Utc>> {
        self.limits_for(starts)
            .iter()
            .filter_map(|limit| limit.end(starts.at(limit.from)?))
            .min()
    }
}
