import http.client
import unittest

from wordpress_security_auditor import (
    _safe_read,
    audit,
    check_directory_listing,
    check_user_enumeration,
    check_version_exposure,
    check_xmlrpc,
    main,
    normalize_url,
)

HARDENED_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def fake_site(pages):
    def fetcher(url):
        for suffix, response in pages.items():
            if url.endswith(suffix):
                return response
        return 404, {}, "not found"

    return fetcher


class TestChecks(unittest.TestCase):
    def test_generator_version_detected(self):
        html = '<meta name="generator" content="WordPress 6.7.1" />'
        finding = check_version_exposure(html, 404, "")
        self.assertEqual(finding["status"], "warn")
        self.assertIn("6.7.1", finding["detail"])

    def test_readme_exposure(self):
        self.assertEqual(check_version_exposure("<html></html>", 200, "WordPress readme")["status"], "warn")

    def test_no_exposure_passes(self):
        self.assertEqual(check_version_exposure("<html></html>", 404, "")["points"], 15)

    def test_xmlrpc_reachable_warns(self):
        self.assertEqual(check_xmlrpc(405, "XML-RPC server accepts POST requests only.")["status"], "warn")
        self.assertEqual(check_xmlrpc(404, "not found")["status"], "pass")

    def test_directory_listing_detected(self):
        body = "<title>Index of /wp-content/uploads</title>"
        self.assertEqual(check_directory_listing(200, body)["status"], "fail")
        self.assertEqual(check_directory_listing(403, "Forbidden")["status"], "pass")

    def test_user_enumeration_counts_without_names(self):
        body = '[{"id": 1, "slug": "secret-admin-name"}, {"id": 2, "slug": "editor"}]'
        finding = check_user_enumeration(200, body)
        self.assertEqual(finding["status"], "warn")
        self.assertIn("2 author", finding["detail"])
        self.assertNotIn("secret-admin-name", finding["detail"])

    def test_user_enumeration_blocked_passes(self):
        self.assertEqual(check_user_enumeration(401, '{"code":"rest_forbidden"}')["status"], "pass")


class TestAudit(unittest.TestCase):
    def test_hardened_site_scores_high(self):
        fetcher = fake_site(
            {
                "/": (200, HARDENED_HEADERS, '<link href="/wp-content/themes/x/style.css">'),
                "/readme.html": (404, {}, ""),
                "/xmlrpc.php": (404, {}, ""),
                "/wp-content/uploads/": (403, {}, "Forbidden"),
                "/wp-json/wp/v2/users": (401, {}, "{}"),
            }
        )
        result = audit("example.com", fetcher=fetcher)
        self.assertTrue(result["looks_like_wordpress"])
        self.assertEqual((result["score"], result["grade"]), (100, "A"))

    def test_normalize_url(self):
        self.assertEqual(normalize_url("example.com/"), "https://example.com")

    def test_cli_requires_authorized_flag(self):
        self.assertEqual(main(["https://example.com"]), 2)

    def test_safe_read_tolerates_incomplete_chunked_body(self):
        class Truncated:
            def read(self, _n):
                raise http.client.IncompleteRead(b"partial body")

        self.assertEqual(_safe_read(Truncated()), "partial body")


if __name__ == "__main__":
    unittest.main()
