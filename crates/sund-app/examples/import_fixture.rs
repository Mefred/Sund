//! Synthetic interoperability fixture for the browser tests.
use std::io::Write;
fn main() {
    let xml = r#"<PACKETTRACER5><VERSION>9.0</VERSION><NETWORK>
 <DEVICES><DEVICE><ENGINE><TYPE model="PC-PT">Pc</TYPE>
 <NAME>TrainingPC</NAME></ENGINE></DEVICE></DEVICES>
 <LINKS/></NETWORK></PACKETTRACER5>"#;
    let xml = if std::env::args().any(|arg| arg == "pka") {
        format!("<PACKETTRACER5_ACTIVITY><ACTIVITY/>{xml}</PACKETTRACER5_ACTIVITY>")
    } else {
        xml.into()
    };
    std::io::stdout()
        .write_all(&sund_compat::pkt::encode(&xml))
        .unwrap();
}
