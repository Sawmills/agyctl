//! Thin entry point for the `agyctl` binary.

#[tokio::main]
async fn main() {
    match agyctl::run_cli().await {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            std::process::exit(1);
        }
    }
}
