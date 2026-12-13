// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Build script embedding Windows application icon and version metadata.

fn main() {
    windows_icon();
}

#[cfg(windows)]
fn windows_icon() {
    println!("cargo:rerun-if-changed=../../packaging/icons/pw.dcr.Koban.ico");

    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../packaging/icons/pw.dcr.Koban.ico");
    res.set("FileDescription", "Decred Koban");
    res.set("ProductName", "Decred Koban");
    res.set(
        "Comments",
        "Pure-Rust Decred desktop wallet with SPV, StakeShuffle privacy, automated staking, and built-in Tor",
    );
    res.set(
        "LegalCopyright",
        "Copyright (c) 2026 The Decred Koban developers",
    );

    if let Err(e) = res.compile() {
        println!("cargo:warning=no Windows icon embedded: {e}");
    }
}

#[cfg(not(windows))]
fn windows_icon() {}
