//! Native reference for the browser parity test.
fn main() {
    if std::env::args().nth(1).as_deref() == Some("triangle") {
        let mut s = sund_app::Studio::triangle().unwrap();
        for c in ["enable", "conf t", "spanning-tree priority 4096", "end"] {
            s.terminal("SW0", c, false).unwrap();
        }
        assert!(s.skip_minute());
        println!("{}", s.view(0));
    } else {
        let mut s = sund_app::Studio::new(sund_app::demo_spec()).unwrap();
        s.terminal("PC0", "ping 192.168.1.2", false).unwrap();
        println!("{}", s.view(0));
    }
}
