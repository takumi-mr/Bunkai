//! Writes `app/openapi.json`, from which the frontend's types are generated (`task api`).

fn main() -> std::io::Result<()> {
    std::fs::write(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../app/openapi.json"),
        bunkai_api::openapi_json(),
    )
}
