//! The register of information DORA asks a financial entity to keep about its contracts with ICT
//! third-party service providers (Regulation (EU) 2022/2554, Article 28(3)), in the templates of
//! Implementing Regulation (EU) 2024/2956 as corrected on 19 September 2025.
//!
//! It holds one financial entity, its functions, its providers and their subcontractors, the
//! contracts and the assessment of what they provide. It does not hold the entity's group and
//! branches, and it neither builds nor checks the file an authority takes.

mod companies;
pub mod entity;
pub mod export;
pub mod facts;
pub mod functions;
mod gaps;
pub mod register;
pub mod subcontractors;
mod tables;
