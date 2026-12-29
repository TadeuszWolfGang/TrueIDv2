"""Run with Playwright and a release archive. Only fixture requests cross stdin."""
import base64
import csv
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit


def fixture():
    sys.path.insert(0, str(Path(__file__).parent))
    from test_audit import Server
    with tempfile.TemporaryDirectory() as work, Server(Path(work)).start() as server:
        with sqlite3.connect(server.db) as db:
            for i in range(1, 115):
                ip = f"192.0.2.{i}"
                name = f"alice{i}" if i <= 108 else "bob"
                source = ("vpn_anyconnect", "VpnAnyConnect")[i % 2] if i <= 110 else "Radius"
                db.execute("INSERT INTO mappings(ip,user,source,last_seen,confidence,mac,vendor,is_active) "
                           "VALUES(?,?,?,strftime('%Y-%m-%dT%H:%M:%SZ','now'),90,?,?,?)",
                           (ip, name, source, f"00:0a:bb:cc:dd:{i:02x}", "Cisco" if i <= 103 else "Other", i <= 109))
                db.execute("INSERT INTO events(ip,user,source,timestamp,raw_data) VALUES(?,?,?,datetime('now'),'')",
                           (ip, name, source))
        for line in sys.stdin:
            path = line.strip()
            if not path.startswith("/") or path.startswith("//"):
                raise ValueError("Invalid fixture path")
            code, headers, body = server.request(path)
            safe = {k: v for k, v in headers.items()
                    if k.lower() not in ("connection", "transfer-encoding", "set-cookie", "content-length")}
            print("REPLY", json.dumps([code, safe, base64.b64encode(body).decode()]), flush=True)


def check_filters(page):
    for kind, q, source, active, expected in [
            ("mappings", "Cisco", "", "", 103), ("mappings", "lic", "", "", 108),
            ("mappings", "00:0a:bb:cc:dd:03", "", "", 1), ("mappings", "", "", "false", 5),
            ("mappings", "", "VpnAnyConnect", "true", 109), ("mappings", "", "vpn_anyconnect", "", 110),
            ("events", "lic", "", "", 108), ("events", "", "VpnAnyConnect", "", 110),
            ("events", "", "vpn_anyconnect", "", 110)]:
        result = page.evaluate("""async ([kind,q,source,active]) => {
          const m=kind==='mappings', field=id=>document.getElementById(id);
          const dropdown=field(m?'mappings-source':'search-source');
          if (source==='vpn_anyconnect') dropdown.add(new Option(source,source));
          dropdown.value=source;
          field(m?'mappings-search':'search-q').value=q;
          field('mappings-active').value=active;
          field('search-scope').value='events';
          const ids=[];
          for (let index=1;index<=4;index++){
            await (m ? loadMappings(index) : doSearch(index));
            const selector=m?'#mappings-body [data-timeline-type="ip"]':'#search-events-body tr td:first-child';
            ids.push(...Array.from(document.querySelectorAll(selector),node=>node.textContent));
            const next=field(m?'mappings-paging':'search-paging').querySelector('[data-page="'+(index+1)+'"]');
            if(!next) break;
          }
          const data=await (await fetch(exportUrl(kind,'json'))).json();
          const csv=await (await fetch(exportUrl(kind,'csv'))).text();
          return [ids,data.map(row=>String(m?row.ip:row.id)),csv];
        }""", [kind, q, source, active])
        table, api, text = result
        data = [row["ip" if kind == "mappings" else "id"] for row in csv.DictReader(io.StringIO(text))]
        assert len(set(table)) == len(table) == expected, (kind, q, source, active, table[:4], len(table))
        assert sorted(table) == sorted(api) == sorted(data), (kind, q, source)
        print("matched", kind, q, source, active, expected)


def check_refresh(page):
    result = page.evaluate("""async () => {
        clearTabTimers();
        const original = window.fetch;
        const field = document.getElementById('mappings-search');
        document.getElementById('mappings-active').value = '';
        document.getElementById('mappings-source').value = '';
        const view = () => [
          document.querySelector('#mappings-body [data-timeline-type="ip"]').textContent,
          ...Array.from(document.querySelectorAll('#mappings-stats strong'), n=>n.textContent)
        ];
        let calls = 0, release;
        const trigger = () => {for (let i=0;i<60;i++) handleMappingUpdate({});};
        window.fetch = async (url, opts) => {
          if (!String(url).startsWith('/api/v2/search?')) return original(url, opts);
          calls++;
          const response = await original(url,{credentials:'include'});
          if (calls!==1) return response;
          // Deliberately ignore cancellation, as a late cached response might.
          return new Promise(resolve => { release = () => resolve(response); });
        };
        async function waitForHold() {
          for (let i=0;i<400 && !release;i++) await new Promise(r=>setTimeout(r,10));
          if (!release) throw Error('Request was never suspended');
        }
        try {
          field.value = 'Cisco';
          const stale = loadMappings(1);
          await waitForHold();
          trigger();
          field.value = 'bob';
          await loadMappings(1);
          const fresh = view();
          release();
          await stale;
          const after = view();
          const total = calls;
          calls = 0;
          release = null;
          const same = loadMappings(1);
          await waitForHold();
          trigger();
          release();
          await same;
          return [fresh, after, view(), total, calls];
        } finally { window.fetch = original; }
    }""")
    first, after, final, changed_calls, same_calls = result
    assert first == after == final, result
    assert first[1:4] == ["6", "1", "5"] and "VpnAnyConnect: 2" in first[4], result
    assert (changed_calls, same_calls) == (2, 2), result
    print("SSE: two bursts of 60, stale result ignored, filtered counts", first[1:4], "calls", result[-2:])


def run(archive):
    from playwright.sync_api import sync_playwright
    script = Path(__file__).resolve().with_name("test-audit.sh")
    with subprocess.Popen([str(script), archive, "browser"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as backend, sync_playwright() as pw:
        def handle(route):
            url = urlsplit(route.request.url)
            if (url.netloc != "console.example.test" or url.scheme != "https" or route.request.method != "GET"
                    or url.path == "/api/v2/events/stream"):
                route.abort()
                return
            print(url.path + ("?" + url.query if url.query else ""), file=backend.stdin, flush=True)
            while line := backend.stdout.readline():
                if line.startswith("REPLY "):
                    code, headers, payload = json.loads(line[6:])
                    route.fulfill(status=code, headers=headers, body=base64.b64decode(payload))
                    return
            raise RuntimeError("Backend exited")

        browser = pw.chromium.launch()
        try:
            page = browser.new_page(service_workers="block")
            page.route("**/*", handle)
            page.on("pageerror", lambda exc: print("page error", exc))
            page.goto("https://console.example.test/")
            page.wait_for_function("() => window.currentUser && document.querySelector('#mappings-body a')")
            check_filters(page)
            check_refresh(page)
        finally:
            browser.close()
            backend.stdin.close()
        assert backend.wait(timeout=45) == 0


if __name__ == "__main__":
    if sys.argv[1] == "browser":
        fixture()
    else:
        run(sys.argv[1])
