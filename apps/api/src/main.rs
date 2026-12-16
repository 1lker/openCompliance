use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    open_compliance_api::run()
}
