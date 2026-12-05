use super::*;

#[test]
fn after_cursor_passes_ids_through_and_refuses_nul() {
    let query = |after: Option<&str>| {
        Ok(Query(AfterQuery {
            after: after.map(str::to_owned),
        }))
    };
    assert!(matches!(after_cursor(query(None)), Ok(None)));
    assert!(matches!(
        after_cursor(query(Some("0a1b-2c"))),
        Ok(Some(after)) if after == "0a1b-2c"
    ));
    let Err((status, body)) = after_cursor(query(Some("a\0b"))) else {
        panic!("a cursor with a NUL byte must be refused");
    };
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body.0.error, "invalid_request");
}
