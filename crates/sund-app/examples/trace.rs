//! Native reference for the browser parity test.
fn main() {
    let mut s = sund_app::Studio::new(sund_app::demo_spec()).unwrap();
    s.terminal("PC0", "ping 192.168.1.2", false).unwrap();
    println!("{}", s.view(0));
}
