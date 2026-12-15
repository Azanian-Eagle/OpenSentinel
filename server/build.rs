fn main() {
    let target = std::env::var("TARGET").unwrap();
    if target.contains("apple") {
        println!("cargo:rustc-link-lib=c++");
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            let cc = std::env::var("CC").unwrap_or_else(|_| "clang".to_string());
            if let Ok(output) = std::process::Command::new(cc)
                .arg("--print-search-dirs")
                .output()
            {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Some(base) = stdout.lines().find_map(|l| l.strip_prefix("libraries: =")) {
                    println!("cargo:rustc-link-search={base}/lib/darwin");
                    println!("cargo:rustc-link-lib=clang_rt.osx");
                }
            }
        }
    } else if target.contains("linux") {
        println!("cargo:rustc-link-lib=stdc++");
    }
}
