//! Reports an incident owes to authorities under NIS2 and DORA.
//!
//! A person says whether a law's reporting duty applies to an incident and enters the moments its
//! deadlines count from; the application only counts. The deadlines are data (`laws`), each with
//! the provision it comes from. The 72 hours of GDPR Article 33 stay with the breach assessment
//! (`clock`).

pub mod laws;
pub mod routes;
pub mod store;
pub mod types;
