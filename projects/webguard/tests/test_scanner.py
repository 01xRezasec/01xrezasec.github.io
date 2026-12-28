import socket
import ssl
import unittest
from unittest.mock import MagicMock, patch

from webguard.scanner import (
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _check_destination,
    _request,
    _validate_url,
)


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


class PinnedConnectionTests(unittest.TestCase):
    def test_http_connection_uses_pinned_ip_not_hostname(self):
        connection = _PinnedHTTPConnection(
            "example.test", 80, "93.184.216.34", 3
        )
        self.assertEqual(connection.host, "example.test")
        self.assertEqual(connection._pinned_address, "93.184.216.34")

    def test_https_connection_retains_hostname_for_tls(self):
        context = ssl.create_default_context()
        connection = _PinnedHTTPSConnection(
            "example.test", 443, "93.184.216.34", 3, context
        )
        self.assertEqual(connection.host, "example.test")
        self.assertEqual(connection._pinned_address, "93.184.216.34")
        self.assertIs(connection._context, context)

    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch("webguard.scanner._check_destination", return_value=["93.184.216.34"])
    def test_request_connects_to_validated_ip_without_second_dns_lookup(
        self, _mock_check, mock_connection
    ):
        fake = MagicMock()
        fake.getresponse.return_value.status = 200
        fake.getresponse.return_value.getheaders.return_value = [
            ("Content-Type", "text/html")
        ]
        fake.getresponse.return_value.getheader.return_value = None
        mock_connection.return_value = fake

        result = _request("http://example.test/path", 4, False)

        mock_connection.assert_called_once_with(
            "example.test", 80, "93.184.216.34", 4
        )
        fake.request.assert_called_once()
        self.assertEqual(result[0], 200)
        self.assertEqual(result[3], ["93.184.216.34"])
        fake.close.assert_called_once()
