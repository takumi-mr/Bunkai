fn main() {
    // tauri-build does not watch the icons, so replacing them would keep the old ones
    println!("cargo:rerun-if-changed=icons");
    tauri_build::build();
}
