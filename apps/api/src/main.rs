use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    open_compliance_api::run().await
}
