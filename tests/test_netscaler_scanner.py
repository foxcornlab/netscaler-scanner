import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import netscaler_scanner as ns


class GradeTest(unittest.TestCase):
    def v(self, version, product="adc", variant=None):
        return ns.grade(version, product, variant)["verdict"]

    def test_fixed_builds(self):
        self.assertEqual(self.v("14.1-73.64"), "PATCHED")
        self.assertEqual(self.v("14.1-73.99"), "PATCHED")
        self.assertEqual(self.v("13.1-64.43"), "PATCHED")
        self.assertEqual(self.v("14.1-74.36", "console"), "PATCHED")
        self.assertEqual(self.v("14.1-73.64", "svm"), "PATCHED")

    def test_november_builds_still_vulnerable(self):
        # Nov 2026 fixed builds do not cover the Dec bulletins.
        self.assertEqual(self.v("14.1-73.57"), "VULNERABLE")
        self.assertEqual(self.v("13.1-64.39"), "VULNERABLE")
        self.assertEqual(self.v("14.1-73.63"), "VULNERABLE")

    def test_console_build_is_higher_than_adc(self):
        # 14.1-73.64 patches ADC but not Console (needs 74.36).
        self.assertEqual(self.v("14.1-73.64", "console"), "VULNERABLE")
        self.assertEqual(self.v("14.1-74.35", "console"), "VULNERABLE")
        self.assertEqual(self.v("14.1-74.36", "agent"), "PATCHED")

    def test_fips_and_ndcpp_floors(self):
        self.assertEqual(self.v("13.1-37.296", variant="fips"), "PATCHED")
        self.assertEqual(self.v("13.1-37.295", variant="fips"), "VULNERABLE")
        self.assertEqual(self.v("13.1-37.296", variant="ndcpp"), "PATCHED")
        # Same build graded as standard 13.1 is far below 64.43.
        self.assertEqual(self.v("13.1-37.296"), "VULNERABLE")
        self.assertEqual(self.v("14.1-73.64 FIPS"), "PATCHED")

    def test_show_ns_version_format(self):
        self.assertEqual(self.v("NetScaler NS14.1: Build 73.57.nc, Date: Nov 2026"),
                         "VULNERABLE")
        self.assertEqual(self.v("NetScaler NS13.1: Build 64.43.nc"), "PATCHED")

    def test_bare_release_unknown(self):
        self.assertEqual(self.v("14.1"), "UNKNOWN")
        self.assertEqual(self.v(""), "UNKNOWN")
        self.assertEqual(self.v("garbage"), "UNKNOWN")

    def test_eol_and_unlisted(self):
        self.assertEqual(self.v("13.0-92.21"), "VULNERABLE")
        self.assertEqual(self.v("12.1-55.302"), "VULNERABLE")
        self.assertEqual(self.v("15.1-10.1"), "UNKNOWN")
        self.assertEqual(self.v("13.1-64.43", "console"), "UNKNOWN")


CONF_GATEWAY = """#NS14.1 Build 73.57
add vpn vserver gw SSL 192.0.2.10 443
add lb vserver web HTTP 192.0.2.11 80
add service dns1 192.0.2.53 ADNS 53
add HA node 1 192.0.2.2
add gslb site site1 192.0.2.20
"""

CONF_MINIMAL = """add lb vserver web TCP 192.0.2.11 8080
"""


class ConfigTest(unittest.TestCase):
    def test_gateway_conf_exposure(self):
        exposure, flash = ns.check_config(CONF_GATEWAY, "adc")
        self.assertEqual(exposure["CVE-2026-141111"], "EXPOSED")
        self.assertEqual(exposure["CVE-2026-141112"], "EXPOSED")
        self.assertEqual(exposure["CVE-2026-141113"], "EXPOSED")  # HA node
        self.assertEqual(exposure["CVE-2026-141116"], "EXPOSED")
        self.assertEqual(exposure["CVE-2026-141117"], "EXPOSED")
        self.assertEqual(exposure["CVE-2026-141120"], "EXPOSED")
        self.assertEqual(exposure["CVE-2026-141110"], "NOT-EXPOSED")  # SVM only
        self.assertEqual(exposure["CVE-2026-141122"], "NOT-EXPOSED")  # Console only
        self.assertEqual(flash, [])

    def test_minimal_conf(self):
        exposure, _ = ns.check_config(CONF_MINIMAL, "adc")
        self.assertEqual(exposure["CVE-2026-141111"], "NOT-EXPOSED")
        self.assertEqual(exposure["CVE-2026-141112"], "EXPOSED")  # lb vserver
        self.assertEqual(exposure["CVE-2026-141120"], "EXPOSED")  # always
        self.assertEqual(exposure["CVE-2026-141121"], "POSSIBLE")

    def test_svm_and_console_scope(self):
        exposure, _ = ns.check_config("", "svm")
        self.assertEqual(exposure["CVE-2026-141110"], "EXPOSED")
        exposure, _ = ns.check_config("", "console")
        self.assertEqual(exposure["CVE-2026-141122"], "EXPOSED")
        self.assertEqual(exposure["CVE-2026-141123"], "EXPOSED")

    def test_flashhill_header(self):
        conf = CONF_MINIMAL + 'add authentication policy p1 -rule "HTTP.REQ.HEADER(\\"Sec-Fetch-Vpnmfa\\").EXISTS"\n'
        _exposure, flash = ns.check_config(conf, "adc")
        self.assertEqual(len(flash), 1)
        result = ns.assess({"version": "14.1-73.64", "ns_conf_text": conf})
        self.assertEqual(result["verdict"], "COMPROMISE-INDICATOR")


class UrlTest(unittest.TestCase):
    def test_fingerprint_mock(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html>NetScaler Gateway /logon/LogonPoint</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            r = ns.fingerprint_url("http://127.0.0.1:%d" % srv.server_address[1])
            self.assertEqual(r["verdict"], "UNKNOWN")
            self.assertIn("fingerprint", r)
        finally:
            srv.shutdown()


class CliTest(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(ns.main(["--version", "14.1-73.64"]), 0)
        self.assertEqual(ns.main(["--version", "14.1-73.57"]), 1)
        self.assertEqual(ns.main(["--version", "14.1"]), 2)
        self.assertEqual(ns.main(["--list"]), 0)

    def test_inventory(self):
        fleet = [{"name": "gw1", "version": "14.1-73.57"},
                 {"name": "console1", "version": "14.1-74.36", "product": "console"}]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(fleet, fh)
            path = fh.name
        try:
            self.assertEqual(ns.main(["--inventory-json", path, "--json"]), 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()


class MorePreconditionTest(unittest.TestCase):
    def exp(self, conf, cve):
        return ns.check_config(conf, "adc")[0][cve]

    def test_aaa_vserver(self):
        self.assertEqual(self.exp("add authentication vserver aaa SSL 192.0.2.1 443\n",
                                  "CVE-2026-141111"), "EXPOSED")

    def test_lsn_alg(self):
        self.assertEqual(self.exp("add lsn group g1 -clientname c1 -sipalg ENABLED\n",
                                  "CVE-2026-141112"), "EXPOSED")

    def test_dhcp_client(self):
        self.assertEqual(self.exp("set ns dhcpParams -dhcpClient ON\n",
                                  "CVE-2026-141113"), "EXPOSED")

    def test_dynamic_routing(self):
        self.assertEqual(self.exp("enable ns feature ipv6pt ospf\n",
                                  "CVE-2026-141114"), "EXPOSED")
        self.assertEqual(self.exp("enable ns feature LB\n",
                                  "CVE-2026-141114"), "NOT-EXPOSED")

    def test_ssl_vserver(self):
        self.assertEqual(self.exp("add lb vserver web SSL 192.0.2.1 443\n",
                                  "CVE-2026-141115"), "EXPOSED")

    def test_wasm(self):
        self.assertEqual(self.exp("add wasm module m1 -src local\n",
                                  "CVE-2026-141118"), "EXPOSED")

    def test_appfw(self):
        self.assertEqual(self.exp("add appfw profile p1\n",
                                  "CVE-2026-141119"), "EXPOSED")

    def test_mgmt_access(self):
        self.assertEqual(self.exp("add ns ip 192.0.2.5 255.255.255.0 -mgmtAccess ENABLED\n",
                                  "CVE-2026-141121"), "EXPOSED")

    def test_flashhill_auth_header(self):
        _e, flash = ns.check_config('add cs policy p -rule "Sec-Fetch-VpnAuth"\n', "adc")
        self.assertEqual(len(flash), 1)

    def test_comment_lines_ignored(self):
        self.assertEqual(self.exp("# add vpn vserver old SSL 192.0.2.1 443\n",
                                  "CVE-2026-141111"), "NOT-EXPOSED")
