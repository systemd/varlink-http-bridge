// SPDX-License-Identifier: LGPL-2.1-or-later

//! Sets two cfgs:
//! - `ossl350` if openssl-sys was built against OpenSSL 3.5 or newer, for
//!   the code that uses the ML-DSA API of openssl
//! - `ml_dsa` if the TLS library we build with has ML-DSA at all, for the
//!   code around our ML-DSA-87 certificate

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(ossl350)");
    println!("cargo:rustc-check-cfg=cfg(ml_dsa)");
    // Ubuntu 24.04 LTS and Debian 12 have no OpenSSL 3.5. Once they no
    // longer need to be supported, require 3.5 and drop both cfgs, this build
    // script and the openssl-sys dependency.
    //
    // openssl-sys passes its version to dependents through its links key:
    // https://doc.rust-lang.org/cargo/reference/build-scripts.html#the-links-manifest-key
    let ossl350 = std::env::var("DEP_OPENSSL_VERSION_NUMBER")
        .is_ok_and(|v| u64::from_str_radix(&v, 16).is_ok_and(|v| v >= 0x3050_0000));
    if ossl350 {
        println!("cargo:rustc-cfg=ossl350");
    }
    // openssl has ML-DSA from 3.5 on, rustls with aws-lc-rs always. A
    // build with rustls has no openssl-sys, so with `ossl350` alone it
    // would end up without the ML-DSA-87 certificate.
    if ossl350 || std::env::var_os("CARGO_FEATURE_TLS_RUSTLS").is_some() {
        println!("cargo:rustc-cfg=ml_dsa");
    }
}
