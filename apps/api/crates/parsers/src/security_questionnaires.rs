//! The files of a security questionnaire: finding the questions in a customer's Excel, Word or CSV
//! file (`parse`), and writing the answers into the same Excel (`workbook`) or Word (`document`)
//! file. A file with active content (`active`) is never written.

mod active;
pub mod document;
pub mod parse;
mod pdf_text;
pub mod workbook;
