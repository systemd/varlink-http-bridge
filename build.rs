// SPDX-License-Identifier: LGPL-2.1-or-later

//! Sets the `ossl350` cfg if openssl-sys was built against OpenSSL 3.5 or
//! newer, which ML-DSA needs.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(ossl350)");
    // Ubuntu 24.04 LTS and Debian 12 have no OpenSSL 3.5. Once they no
    // longer need to be supported, require 3.5 and drop the cfg, this build
    // script and the openssl-sys dependency.
    //
    // openssl-sys passes its version to dependents through its links key:
    // https://doc.rust-lang.org/cargo/reference/build-scripts.html#the-links-manifest-key
    if let Ok(version) = std::env::var("DEP_OPENSSL_VERSION_NUMBER")
        && u64::from_str_radix(&version, 16).is_ok_and(|version| version >= 0x3050_0000)
    {
        println!("cargo:rustc-cfg=ossl350");
    }
}
