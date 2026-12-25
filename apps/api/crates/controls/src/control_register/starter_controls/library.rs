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

/// Copies the connector tests each entry of the shipped library names into
/// `shipped_starter_control_tests`, which decides the tests of an adopted control
/// (`evidence_schedule::control_test_rules`). Runs at every start, after the migrations. A test
/// that stays keeps the time it was first recorded, and one an entry no longer names keeps its row
/// with the time it was dropped, also when only an adoption still remembers it. The rows of an entry
/// that left the library stay as they are, as its controls do.
pub async fn sync_connector_tests(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    let Ok(library) = shipped() else {
        return Ok(());
    };
    let (entries, rules): (Vec<&str>, Vec<&str>) = library
        .entries
        .iter()
        .flat_map(|entry| {
            entry.connector_tests.iter().map(|rule| {
                let id = rule.split_once('@').map_or(rule.as_str(), |(id, _)| id);
                (entry.id.as_str(), id)
            })
        })
        .unzip();
    let listed: Vec<&str> = library
        .entries
        .iter()
        .map(|entry| entry.id.as_str())
        .collect();
    let mut tx = pool.begin().await?;
    sqlx::query("LOCK TABLE shipped_starter_control_tests IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE shipped_starter_control_tests stored SET removed_at = statement_timestamp()
         WHERE stored.removed_at IS NULL AND stored.entry_id = ANY($3)
           AND NOT EXISTS (
             SELECT 1 FROM unnest($1::text[], $2::text[]) AS shipped(entry_id, rule_id)
             WHERE (shipped.entry_id, shipped.rule_id) = (stored.entry_id, stored.rule_id))",
    )
    .bind(&entries)
    .bind(&rules)
    .bind(&listed)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO shipped_starter_control_tests (entry_id, rule_id)
         SELECT * FROM unnest($1::text[], $2::text[])
         ON CONFLICT (entry_id, rule_id) DO UPDATE SET removed_at = NULL
         WHERE shipped_starter_control_tests.removed_at IS NOT NULL",
    )
    .bind(&entries)
    .bind(&rules)
    .execute(&mut *tx)
    .await?;
    // What an adoption names and neither the library nor the table does was dropped before the
    // table could record it: it ends now.
    sqlx::query(
        "INSERT INTO shipped_starter_control_tests (entry_id, rule_id, removed_at)
         SELECT DISTINCT adopted.library_entry_id, split_part(tests.rule, '@', 1), statement_timestamp()
         FROM control_adoption_entries adopted
         CROSS JOIN LATERAL jsonb_array_elements_text(
             CASE WHEN jsonb_typeof(adopted.library_entry->'connectorTests') = 'array'
                  THEN adopted.library_entry->'connectorTests' ELSE '[]'::jsonb END
         ) AS tests(rule)
         WHERE adopted.control_id IS NOT NULL AND adopted.library_entry_id = ANY($1)
         ON CONFLICT DO NOTHING",
    )
    .bind(&listed)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}
