use bunkai_service::{RawOptions, Service};

const APK: &[u8] = include_bytes!("../../../samples/android/sample.apk");
const SO: &[u8] = include_bytes!("../../../samples/libgreet.so");

/// The sample APK, which holds `lib/x86_64/libgreet.so` next to its DEX file.
fn apk() -> Vec<u8> {
    APK.to_vec()
}

fn arch(svc: &Service) -> String {
    serde_json::to_value(svc.info().unwrap().arch)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn switches_between_the_parts_of_an_apk() {
    let svc = Service::new();
    assert!(svc.package().is_none());
    svc.open_bytes("app.apk", apk(), &RawOptions::default())
        .unwrap();
    let p = svc.package().unwrap();
    assert_eq!(p.current, None);
    assert_eq!(p.manifest.as_ref().unwrap().package, "com.example");
    let kinds: Vec<_> = p.entries.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["manifest", "dex", "native", "resources"]);
    assert_eq!(arch(&svc), "dalvik");

    svc.package_select(Some("lib/x86_64/libgreet.so")).unwrap();
    assert_eq!(arch(&svc), "x86_64");
    assert_eq!(
        svc.package().unwrap().current.as_deref(),
        Some("lib/x86_64/libgreet.so")
    );

    // only DEX files and native libraries can be analysed
    assert!(svc.package_select(Some("resources.arsc")).is_err());
    assert!(svc.package_select(Some("nope")).is_err());

    svc.package_select(None).unwrap();
    assert_eq!(arch(&svc), "dalvik");
    assert_eq!(svc.package().unwrap().current, None);
}

#[test]
fn another_file_closes_the_package() {
    let svc = Service::new();
    svc.open_bytes("app.apk", apk(), &RawOptions::default())
        .unwrap();
    svc.open_bytes("libgreet.so", SO.to_vec(), &RawOptions::default())
        .unwrap();
    assert!(svc.package().is_none());
    assert!(svc.package_select(None).is_err());
}
