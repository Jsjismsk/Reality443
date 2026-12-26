import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import manager as m


class Issuance(unittest.TestCase):
    def test_blocked(self):
        msg = "HTTP 429 urn:ietf:params:acme:error:rateLimited - retry after 2030-01-01 21:12:30 UTC"
        with patch.object(m.time, "time", return_value=1):
            self.assertIn("2030-01-01 21:12:30", m.issuance_failure(msg))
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

    def test_rate_limit_is_domain_specific(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "log"
            log.write_text(
                '{"identifier":"old.example.org","error":"HTTP 429 rateLimited retry after 2099-12-25 01:56:37 UTC"}\n'
            )
            self.assertIn("01:56:37", m.prior_limit("old.example.org", log))
            self.assertEqual(m.prior_limit("new.example.org", log), "")

    def test_healthy_certificate_requires_no_request(self):
        with (
            patch.object(m, "existing_cert", return_value=True),
            patch.object(m, "acme_helper") as h,
        ):
            m.ensure_certificate("example.org")
            h.assert_not_called()

    def test_blocked_domain_does_not_start_caddy(self):
        with (
            tempfile.TemporaryDirectory() as private_root,
            patch.object(m, "root", Path(private_root)),
            patch.object(m, "existing_cert", return_value=False),
            patch.object(m, "prior_limit", return_value="HTTP 429"),
            patch.object(m, "acme_helper") as helper,
            patch.object(m, "rc") as service,
        ):
            with self.assertRaisesRegex(RuntimeError, "429"):
                m.ensure_certificate("blocked.example.org")
            helper.assert_not_called()
            service.assert_not_called()
