"""Bundle the static site as a local HTML file with a dedicated Blob worker."""
import base64
import json
from pathlib import Path

site = Path(__file__).resolve().parents[1] / "target" / "site"
wasm = base64.b64encode((site / "sund_web.wasm").read_bytes()).decode()
worker = f'globalThis.sundBinary="data:application/wasm;base64,{wasm}";\n'
worker += (site / "worker.js").read_text()
app = f'globalThis.sundWorker=URL.createObjectURL(new Blob([{json.dumps(worker)}],{{type:"text/javascript"}}));\n'
app += (site / "app.js").read_text()
app += "\n;"+(site / "activity.js").read_text()
html = (site / "index.html").read_text().replace('<script src="activity.js"></script>', '')
import re
html = re.sub(r'<link[^>]+style.css[^>]*>', lambda _: '<style>'+ (site / "style.css").read_text()+'</style>', html)
html = re.sub(r'<script src="?app.js"?></script>', lambda _: '<script>'+app+'</script>', html)
(site.parent / "Sund.html").write_text(html)
