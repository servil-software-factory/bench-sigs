"""Check the two public Pareto pages against the dashboard and the raw benchmark rows.

Run with `python3 tools/test_pareto.py`. No browser or network required.
"""

import json
import statistics
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / 'docs'
MAIN = 'pareto-3way.html'
MATCHED = 'slincs-matched-pareto-3way.html'
HOSTS = {'m6': 'apple-m6', 'm4': 'apple-m4', 'zen5': 'x86-9700x'}
CLASSICAL = {'ed25519_vg', 'ecdsa_p256_vg', 'ecdsa_secp256k1', 'rsa2048_vg'}


def data(page, name):
    text = (DOCS / page).read_text(encoding='utf-8')
    return json.JSONDecoder().raw_decode(text.split(f'const {name} = ', 1)[1])[0]


class Links(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.links = set()
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.links.add(dict(attrs).get('href'))


def timings(dataset, host):
    samples = {}
    for line in (ROOT / 'results' / dataset / 'raw' / f'{host}.tsv').read_text().splitlines():
        row = line.split('\t')
        if row[0] in CLASSICAL:
            key = tuple(row[:3])
            samples.setdefault(key, []).append(int(row[5]) / int(row[4]) / 1000)
    return {key: round(statistics.median(values), 3) for key, values in samples.items()}


class TestPareto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = data('index.html', 'REPORT')

    def test_dashboard_links(self):
        for path in [DOCS / 'index.html', ROOT / 'tools/build_map.py']:
            links = Links(path.read_text(encoding='utf-8')).links
            for page in (MAIN, MATCHED):
                self.assertIn('./' + page, links, path)

    def test_prequantum(self):
        info = self.report['contenders']
        self.assertEqual({k for k, v in info.items() if v['family'] == 'prequantum'}, CLASSICAL)
        for page, name, dataset in [(MAIN, 'SCHEMES', self.report['results_dir']),
                                    (MATCHED, 'CLASSICAL', '2026-12-10-blincs-128')]:
            with self.subTest(page=page):
                schemes = data(page, name)
                rows = {s['id']: s for s in schemes if s['cls'] == 'prequantum'}
                self.assertEqual(set(rows), CLASSICAL)
                self.assertEqual(len({s['id'] for s in schemes}), len(schemes))
                for platform, host in HOSTS.items():
                    raw = timings(dataset, host)
                    for cid, row in rows.items():
                        self.assertEqual(row['sig'], info[cid]['sig_bytes'])
                        self.assertEqual(row['pk'], info[cid]['pk_bytes'])
                        self.assertEqual(row['name'], info[cid]['name'])
                        expected = {'m6_64', 'm4_64', 'zen5_64'}
                        if page == MAIN:
                            expected.add('m6_1m')
                        self.assertEqual(set(row['m']), expected)  # No extrapolation to Cortex-M.
                        for key in expected:
                            if not key.startswith(platform + '_'):
                                continue
                            m = row['m'][key]
                            self.assertIs(m['approx'], False)
                            self.assertEqual(m['sign'], raw[cid, 'sign', '64 B'])
                            self.assertEqual(m['verify'], raw[cid, 'verify', '1 MiB' if key == 'm6_1m' else '64 B'])
                            if page == MATCHED:
                                self.assertEqual(m['keygen'], raw[cid, 'keygen', 'seed'])


if __name__ == '__main__':
    unittest.main()
