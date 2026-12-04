use super::Source;

mod control_reviews;
mod engagements;
mod evidence_requests;
pub(super) mod exception_decisions;
mod expired_exceptions;
mod findings;
mod policy_acknowledgements;
mod remediation_tasks;
mod vendor_certificates;
mod vendor_reviews;

/// Every kind of work in the queue. Add a work type by writing one source module and listing it here.
pub(super) const SOURCES: &[&Source] = &[
    &control_reviews::SOURCE,
    &evidence_requests::SOURCE,
    &remediation_tasks::SOURCE,
    &exception_decisions::SOURCE,
    &expired_exceptions::SOURCE,
    &policy_acknowledgements::SOURCE,
    &findings::SOURCE,
    &engagements::SOURCE,
    &vendor_reviews::SOURCE,
    &vendor_certificates::SOURCE,
];
