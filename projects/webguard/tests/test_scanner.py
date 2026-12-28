import socket
import ssl
import unittest
import urllib.request
from unittest.mock import patch

from webguard.scanner import _build_opener, _check_destination, _validate_url


def addrinfo(address):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]


class URLValidationTests(unittest.TestCase):
    def test_accepts_http_and_https(self):
        self.assertEqual(_validate_url("http://example.com").scheme, "http")
        self.assertEqual(_validate_url("https://example.com").scheme, "https")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            _validate_url("ftp://example.com")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ValueError):
            _validate_url("https://user:password@example.com")

    def test_rejects_invalid_port(self):
        with self.assertRaises(ValueError):
            _validate_url("https://example.com:99999")


class DestinationSafetyTests(unittest.TestCase):
    @patch("webguard.scanner.socket.getaddrinfo", return_value=addrinfo("127.0.0.1"))
    def test_blocks_loopback_by_default(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("localhost", allow_private=False)

    @patch("webguard.scanner.socket.getaddrinfo", return_value=addrinfo("10.0.0.8"))
    def test_blocks_private_ipv4_by_default(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("internal.example", allow_private=False)

    @patch("webguard.scanner.socket.getaddrinfo", return_value=addrinfo("93.184.216.34"))
    def test_allows_public_ipv4(self, _mock_dns):
        self.assertEqual(
            _check_destination("example.com", allow_private=False),
            ["93.184.216.34"],
        )

    @patch("webguard.scanner.socket.getaddrinfo", return_value=addrinfo("127.0.0.1"))
    def test_private_destination_requires_explicit_lab_override(self, _mock_dns):
        self.assertEqual(
            _check_destination("localhost", allow_private=True),
            ["127.0.0.1"],
        )

    @patch("webguard.scanner.socket.getaddrinfo", return_value=[])
    def test_rejects_empty_dns_response(self, _mock_dns):
        with self.assertRaisesRegex(OSError, "No IP addresses resolved"):
            _check_destination("empty.example", allow_private=False)


class OpenerSafetyTests(unittest.TestCase):
    @patch.dict("os.environ", {"HTTP_PROXY": "http://127.0.0.1:8888",
                               "HTTPS_PROXY": "http://127.0.0.1:8888",
                               "ALL_PROXY": "http://127.0.0.1:8888"})
    def test_proxy_environment_is_not_used(self):
        opener = _build_opener(ssl.create_default_context())
        proxy_handlers = [
            handler for handler in opener.handlers
            if isinstance(handler, urllib.request.ProxyHandler)
        ]
        self.assertTrue(
            all(handler.proxies == {} for handler in proxy_handlers),
            "The opener must not use proxies from the environment.",
        )
