use crate::control_register::evidence_schedule::{
    EvidenceCadence, EvidenceInterval, EvidenceSchedule,
};
pub use open_compliance_parsers::control_register::starter_controls::library::*;

pub(super) trait AdoptionEvidence {
    fn evidence(&self) -> EvidenceSchedule;
}

impl AdoptionEvidence for LibraryEntry {
    /// How a control adopted from this entry is evidenced: the entry's type and automated
    /// test, and for recurring evidence one collection per review interval.
    fn evidence(&self) -> EvidenceSchedule {
        // Migration 0074 maps earlier adoptions with the same table.
        let cadence = match self.evidence_type {
            EvidenceType::AutomatedRule => EvidenceCadence::ContinuousAutomated,
            EvidenceType::RecurringManualEvidence => EvidenceCadence::PeriodicManual,
            EvidenceType::Policy => EvidenceCadence::Policy,
            EvidenceType::Record => EvidenceCadence::EventDriven,
        };
        let interval =
            (cadence == EvidenceCadence::PeriodicManual).then_some(match self.review_interval {
                ReviewInterval::Monthly => EvidenceInterval::Monthly,
                ReviewInterval::Quarterly => EvidenceInterval::Quarterly,
                ReviewInterval::HalfYearly => EvidenceInterval::HalfYearly,
                ReviewInterval::Yearly => EvidenceInterval::Yearly,
            });
        EvidenceSchedule::new(cadence, interval, self.automated_rule.as_deref())
    }
}
