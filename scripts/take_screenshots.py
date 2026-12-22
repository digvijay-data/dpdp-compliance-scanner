"""Capture the dashboard into docs/screenshots (needs Playwright and a running app).

    streamlit run app/streamlit_app.py --server.port 8599 --server.headless true
    python scripts/take_screenshots.py
"""

import subprocess
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
JS = r"""
const { chromium } = require('playwright');
(async () => {
  const [url, out] = process.argv.slice(2);
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1400, height: 880 }, deviceScaleFactor: 2 });
  const ready = async () => { await p.waitForFunction(() => !document.querySelector('[data-testid="stStatusWidget"]')); await p.waitForTimeout(900); };
  const go = async (name) => { await p.locator('section[data-testid="stSidebar"] label', { hasText: name }).last().click(); await ready(); await top(); await p.waitForTimeout(400); };
  const top = () => p.evaluate(() => document.querySelector('[data-testid="stMain"]').scrollTo(0, 0));
  const shot = (n) => p.screenshot({ path: `${out}/${n}.png` });
  await p.goto(url); await p.waitForSelector('h1'); await ready(); await shot('01_gaps');
  await p.locator('summary', { hasText: 'High-risk identifiers stored' }).click(); await p.waitForTimeout(700);
  await p.locator('summary', { hasText: 'High-risk identifiers stored' }).evaluate(e => { e.scrollIntoView({ block: 'start' }); document.querySelector('[data-testid="stMain"]').scrollBy(0, -80); }); await p.waitForTimeout(400); await shot('02_gap_detail');
  await top(); await go('Data map'); await shot('03_data_map');
  await go('Find a person'); await shot('04_find_person');
  await go('Redact'); await shot('05_redact');
  await go('Notice and exports'); await shot('06_notice');
  await go('Law'); await shot('07_law');
  await b.close();
})().catch(e => { console.error(e); process.exit(1); });
"""

if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    script = Path("/tmp/dpdpscan_shots.js")
    script.write_text(JS)
    sys.exit(subprocess.run(["node", str(script), sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8599", str(OUT)]).returncode)
