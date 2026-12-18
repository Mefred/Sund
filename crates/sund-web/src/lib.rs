//! A single serialized request per worker message. Rust owns both buffers.
//! JS borrows their memory until the next call. No host pointers are accepted.
use serde_json::{Value, json};
use std::cell::RefCell;
use sund_app::{Studio, demo_spec};

struct Worker {
    studio: Studio,
    input: Vec<u8>,
    file: Vec<u8>,
    output: Vec<u8>,
    cursor: usize,
}
impl Worker {
    fn handle(&mut self) -> Result<Value, String> {
        let r: Value = serde_json::from_slice(&self.input).map_err(|e| e.to_string())?;
        let field = |key: &str| r[key].as_str().unwrap_or("");
        let mut msg = String::new();
        let mut selection = None;
        let mut terminal = None;
        let op = field("op");
        let mut reset = true;
        match op {
            "init" => {}
            "new" => self.studio = Studio::new(sund_app::empty())?,
            "demo" => self.studio = Studio::new(demo_spec())?,
            "open" => {
                (self.studio, msg) = Studio::open(field("filename"), &self.file)?;
            }
            "terminal" | "tab" => {
                reset = false;
                terminal = Some(
                    self.studio
                        .terminal(field("name"), field("line"), op == "tab")?,
                );
                if op == "tab" || field("line").is_empty() {
                    return Ok(json!({"terminal":terminal}));
                }
            }
            "assess" => {
                let task = sund_activity::Task::Connectivity {
                    from: field("name").into(),
                    to: field("target")
                        .parse()
                        .map_err(|_| "Assessment requires an IPv4 address")?,
                    min_success_pct: 100,
                };
                msg = sund_activity::evaluate(&mut self.studio.net, &[task])[0]
                    .detail
                    .clone();
                reset = false;
            }
            "queue" => {
                self.studio.queue_ping(field("name"), field("target"))?;
                reset = false;
            }
            "step" => {
                reset = false;
                self.studio
                    .advance(r["count"].as_u64().unwrap_or(1) as usize);
            }
            "reset" => self.studio = Studio::new(self.studio.doc.clone())?,
            "save" => return Ok(json!({"file":self.studio.doc.to_json()})),
            _ => {
                let old = self.studio.doc.clone();
                selection = Some(
                    self.studio
                        .edit(serde_json::from_value(r.clone()).map_err(|e| e.to_string())?)?,
                );
                reset = old.nodes != self.studio.doc.nodes || old.links != self.studio.doc.links;
            }
        }
        if reset {
            self.cursor = 0;
        }
        let view = self.studio.view(self.cursor);
        self.cursor = self.studio.net.log().total();
        let doc = (!matches!(op, "step" | "assess" | "queue")).then(|| self.studio.doc.to_json());
        Ok(json!({
            "view":view,"message":msg,"selection":selection,
            "terminal":terminal,"reset":reset,"doc":doc
        }))
    }
}
thread_local! {
    static STATE:RefCell<Worker>=RefCell::new(Worker{
        studio:Studio::new(demo_spec()).unwrap(),
        input:vec![],output:vec![],file:vec![],cursor:0
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn reserve(size: usize, file: bool) -> *mut u8 {
    STATE.with_borrow_mut(|s| {
        let v = if file { &mut s.file } else { &mut s.input };
        v.resize(size, 0);
        v.as_mut_ptr()
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn dispatch() -> *const u8 {
    STATE.with_borrow_mut(|s| {
        let reply = s.handle().unwrap_or_else(|e| json!({"error":e}));
        s.output.clear();
        serde_json::to_writer(&mut s.output, &reply).unwrap();
        s.output.as_ptr()
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn output_size() -> usize {
    STATE.with_borrow(|s| s.output.len())
}
