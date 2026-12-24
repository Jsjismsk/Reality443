import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import manager as m


class Issuance(unittest.TestCase):
    def test_blocked(self):
        msg = "HTTP 429 urn:ietf:params:acme:error:rateLimited - retry after 2030-01-01 21:12:30 UTC"
        with patch.object(m.time, "time", return_value=1):
            self.assertIn("2030-01-02 05:12:30", m.issuance_failure(msg))
            self.assertFalse(m.issuance_failure(msg.replace("2030-01", "2030-99")))
            self.assertFalse(m.issuance_failure("HTTP 404 Certificate not found"))
        with patch.object(m.time, "time", return_value=2_000_000_000):
            self.assertFalse(m.issuance_failure(msg))

    def test_keep_acme(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            new = d / "new"
            new.mkdir()
            base = "        issuer acme {\n            disable_tlsalpn_challenge\n        }\n"
            email = "        issuer acme https://acme.zerossl.com/v2/DV90 {\n            email team@example.org\n            disable_tlsalpn_challenge\n        }\n"
            with patch.object(m, "root", d):
                (new / "Caddyfile").write_text(base)
                (d / "Caddyfile").write_text(base)
                self.assertFalse(m.keep_issuer(new))
                (d / "Caddyfile").write_text(email)
                self.assertTrue(m.keep_issuer(new))
                self.assertEqual((new / "Caddyfile").read_text(), email)
