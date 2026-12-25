// KendiDPI.exe ve Ayarlayici.exe'nin build.rs'i: simge, sürüm bilgisi ve yönetici manifesti.

fn kaynak_derle(ad: &str, simge: &str, aciklama: &str) {
    use std::{env, fs, path::Path};
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../ui/kaynak.rs");
    println!("cargo:rerun-if-changed=../../logo/{simge}.ico");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let out = env::var("OUT_DIR").unwrap();
    let kok = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../logo");
    let v = env::var("CARGO_PKG_VERSION").unwrap();
    let v4 = format!("{},0", v.split('-').next().unwrap().replace('.', ","));
    // Geliştirme derlemesi yönetici istemez: arayüz UAC olmadan denenebilsin.
    let yetki = if env::var("PROFILE").as_deref() == Ok("release") { "requireAdministrator" } else { "asInvoker" };
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="{yetki}" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>
    <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
  </application></compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
    <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
  </windowsSettings></application>
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly></dependency>
</assembly>
"#
    );
    let yol = |p: &Path| p.display().to_string().replace('\\', "/");
    let m = Path::new(&out).join("uygulama.manifest");
    fs::write(&m, manifest).unwrap();
    let rc = Path::new(&out).join("uygulama.rc");
    fs::write(
        &rc,
        format!(
            r#"#pragma code_page(65001)
1 ICON "{ico}"
1 24 "{man}"
1 VERSIONINFO
FILEVERSION {v4}
PRODUCTVERSION {v4}
FILEOS 0x40004
FILETYPE 0x1
{{
  BLOCK "StringFileInfo" {{ BLOCK "041F04B0" {{
    VALUE "CompanyName", "Kendi DPI"
    VALUE "FileDescription", "{aciklama}"
    VALUE "FileVersion", "{v}"
    VALUE "InternalName", "{ad}"
    VALUE "LegalCopyright", "MIT License"
    VALUE "OriginalFilename", "{ad}.exe"
    VALUE "ProductName", "Kendi DPI"
    VALUE "ProductVersion", "{v}"
  }} }}
  BLOCK "VarFileInfo" {{ VALUE "Translation", 0x41F, 0x4B0 }}
}}
"#,
            ico = yol(&kok.join(format!("{simge}.ico"))),
            man = yol(&m),
        ),
    )
    .unwrap();
    embed_resource::compile(&rc, embed_resource::NONE).manifest_required().unwrap();
    // İçe aktarılan sistem DLL'leri yalnız System32'den yüklensin: exe'nin yanına (ör.
    // İndirilenler klasörüne) konmuş aynı adlı bir DLL yönetici yetkisiyle çalışamaz.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
}
