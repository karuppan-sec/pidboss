fn main() {
    let args = [
        "/DRIVER",
        "/SUBSYSTEM:NATIVE",
        "/ENTRY:DriverEntry",
        "/NODEFAULTLIB",
        // Windows demands this of a driver that wants to hear of new processes.
        "/INTEGRITYCHECK",
    ];
    for arg in args {
        println!("cargo:rustc-link-arg-bins={arg}");
    }
}
