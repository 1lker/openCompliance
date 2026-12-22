#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_parsers::register_csv::{Column, MAX_ROWS, read};

const COLUMNS: &[Column] = &[
    Column {
        key: "name",
        aliases: &["title"],
        required: true,
    },
    Column {
        key: "owner",
        aliases: &[],
        required: false,
    },
];

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(table) = read(text, COLUMNS) {
        assert!(!table.rows.is_empty() && table.rows.len() <= MAX_ROWS);
        let mut line = 1;
        for row in &table.rows {
            assert!(row.line > line, "rows keep their order after the header");
            line = row.line;
        }
    }
});
