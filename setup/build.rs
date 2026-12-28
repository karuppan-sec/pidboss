//! Puts the sensor and its rules into the installer. `scripts/make-release.py`
//! packs them and names the file in PIDBOSS_PAYLOAD.

use std::path::Path;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-env-changed=PIDBOSS_PAYLOAD");
    let to = Path::new(&env::var_os("OUT_DIR").unwrap()).join("payload.tar.gz");
    let Some(from) = env::var_os("PIDBOSS_PAYLOAD") else {
        // Enough to check and test the code, and without asking for more
        // rights. Such an installer says that it is empty.
        return fs::write(to, []).expect("writing an empty payload");
    };
    println!("cargo:rerun-if-changed={}", Path::new(&from).display());
    fs::copy(from, to).expect("copying the payload");
    // Windows asks for an administrator as the installer starts.
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'");
}
