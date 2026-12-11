#[tokio::main]
async fn main() -> Result<(), lambda_runtime::Error> {
    pool_trigger::run().await
}
