import socket
import ssl
import unittest
from unittest.mock import MagicMock, call, patch

from webguard.scanner import (
    RequestTimeoutError,
    ScanTimeoutError,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _check_destination,
    _request,
    _validate_url,
    _validate_timeouts,
    scan,
)


def addrinfo(address):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]


class ConnectionFallbackTests(unittest.TestCase):
    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch(
        "webguard.scanner._check_destination",
        return_value=["192.0.2.10", "93.184.216.34"],
    )
    def test_retries_next_validated_ip_when_connection_fails(
        self, _mock_check, mock_connection
    ):
        first = MagicMock()
        first.connect.side_effect = ConnectionRefusedError("connection refused")
        second = MagicMock()
        response = MagicMock()
        response.status = 200
        response.getheaders.return_value = [("Content-Type", "text/plain")]
        response.getheader.return_value = None
        second.getresponse.return_value = response
        mock_connection.side_effect = [first, second]

        result = _request("http://example.test/", 4, False)

        self.assertEqual(result[0], 200)
        self.assertEqual(result[3], ["192.0.2.10", "93.184.216.34"])
        first.connect.assert_called_once()
        first.request.assert_not_called()
        first.close.assert_called_once()
        second.connect.assert_called_once()
        second.request.assert_called_once()
        second.close.assert_called_once()

    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch(
        "webguard.scanner._check_destination",
        return_value=["192.0.2.10", "93.184.216.34"],
    )
    def test_retries_next_validated_ip_after_connect_timeout(
        self, _mock_check, mock_connection
    ):
        first = MagicMock()
        first.connect.side_effect = TimeoutError("connect timed out")
        second = MagicMock()
        response = MagicMock()
        response.status = 200
        response.getheaders.return_value = [("Content-Type", "text/plain")]
        response.getheader.return_value = None
        second.getresponse.return_value = response
        mock_connection.side_effect = [first, second]

        result = _request("http://example.test/", 0.01, False)

        self.assertEqual(result[0], 200)
        first.request.assert_not_called()
        first.close.assert_called_once()
        second.request.assert_called_once()
        second.close.assert_called_once()

    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch(
        "webguard.scanner._check_destination",
        return_value=["192.0.2.10"],
    )
    def test_raises_request_timeout_when_all_connect_attempts_time_out(
        self, _mock_check, mock_connection
    ):
        connection = MagicMock()
        connection.connect.side_effect = TimeoutError("connect timed out")
        mock_connection.return_value = connection

        with self.assertRaises(RequestTimeoutError):
            _request("http://example.test/", 0.01, False)

        connection.request.assert_not_called()
        connection.close.assert_called_once()

    @patch("webguard.scanner._remaining_timeout", side_effect=[4, 4, 4, 1.25, 0.75])
    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch("webguard.scanner._check_destination", return_value=["93.184.216.34"])
    def test_refreshes_live_socket_timeout_after_connect_and_before_response(
        self, _mock_check, mock_connection, _mock_remaining
    ):
        connection = MagicMock()
        response = MagicMock()
        response.status = 200
        response.getheaders.return_value = [("Content-Type", "text/plain")]
        connection.getresponse.return_value = response
        mock_connection.return_value = connection

        result = _request(
            "http://example.test/", 4, False, deadline=123.0
        )

        self.assertEqual(result[0], 200)
        connection.sock.settimeout.assert_has_calls([call(1.25), call(0.75)])
        self.assertEqual(connection.sock.settimeout.call_count, 2)
        connection.close.assert_called_once()

    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch(
        "webguard.scanner._check_destination",
        return_value=["192.0.2.10", "192.0.2.11"],
    )
    def test_timeout_diagnostic_is_accurate_when_attempts_have_mixed_failures(
        self, _mock_check, mock_connection
    ):
        first = MagicMock()
        first.connect.side_effect = TimeoutError("first address timed out")
        second = MagicMock()
        second.connect.side_effect = ConnectionRefusedError("second address refused")
        mock_connection.side_effect = [first, second]

        with self.assertRaisesRegex(
            RequestTimeoutError, "At least one validated address exceeded"
        ) as raised:
            _request("http://example.test/", 0.01, False)

        self.assertIn("first address timed out", str(raised.exception))
        self.assertIn("second address refused", str(raised.exception))
        first.request.assert_not_called()
        second.request.assert_not_called()
        first.close.assert_called_once()
        second.close.assert_called_once()

    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch(
        "webguard.scanner._check_destination",
        return_value=["192.0.2.10", "192.0.2.11"],
    )
    def test_reports_failure_when_all_validated_ips_are_unreachable(
        self, _mock_check, mock_connection
    ):
        first = MagicMock()
        first.connect.side_effect = OSError("first address unavailable")
        second = MagicMock()
        second.connect.side_effect = OSError("second address unavailable")
        mock_connection.side_effect = [first, second]

        with self.assertRaisesRegex(
            OSError, "Could not connect to any validated address"
        ):
            _request("http://example.test/", 4, False)

        first.request.assert_not_called()
        second.request.assert_not_called()
        first.close.assert_called_once()
        second.close.assert_called_once()

    @patch("webguard.scanner._PinnedHTTPSConnection")
    @patch("webguard.scanner._check_destination", return_value=["93.184.216.34"])
    def test_does_not_retry_after_tls_certificate_verification_failure(
        self, _mock_check, mock_connection
    ):
        connection = MagicMock()
        connection.connect.side_effect = ssl.SSLCertVerificationError(
            "certificate verify failed"
        )
        mock_connection.return_value = connection

        with self.assertRaises(ssl.SSLCertVerificationError):
            _request("https://example.test/", 4, False)

        connection.request.assert_not_called()
        connection.close.assert_called_once()

    @patch("webguard.scanner._PinnedHTTPConnection")
    @patch("webguard.scanner._check_destination", return_value=["93.184.216.34"])
    def test_rejects_ambiguous_multiple_location_headers(
        self, _mock_check, mock_connection
    ):
        connection = MagicMock()
        response = MagicMock()
        response.status = 302
        response.getheaders.return_value = [
            ("Location", "https://one.example/"),
            ("Location", "https://two.example/"),
        ]
        connection.getresponse.return_value = response
        mock_connection.return_value = connection

        with self.assertRaisesRegex(ValueError, "multiple Location headers"):
            _request("http://example.test/", 4, False)

        connection.request.assert_called_once()
        connection.close.assert_called_once()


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

    def test_accepts_ipv6_literal_url(self):
        parsed = _validate_url("https://[2001:4860:4860::8888]/")
        self.assertEqual(parsed.hostname, "2001:4860:4860::8888")

    def test_rejects_malformed_ipv6_url(self):
        with self.assertRaisesRegex(ValueError, "Malformed target URL"):
            _validate_url("https://[2001:db8::1")

    def test_rejects_empty_embedded_userinfo(self):
        with self.assertRaisesRegex(ValueError, "embedded credentials"):
            _validate_url("https://@example.com/")

    def test_rejects_hostname_whitespace(self):
        with self.assertRaisesRegex(ValueError, "whitespace"):
            _validate_url("https://bad host.example/")

    def test_timeout_validation_rejects_booleans_and_non_numbers(self):
        for value in (True, "5", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _validate_timeouts(value, None)

    def test_timeout_validation_rejects_oversized_integers(self):
        oversized_integer = 10**1000
        with self.subTest(parameter="timeout"):
            with self.assertRaisesRegex(ValueError, "finite number greater than 0"):
                _validate_timeouts(oversized_integer, None)
        with self.subTest(parameter="total_timeout"):
            with self.assertRaisesRegex(ValueError, "finite number greater than 0"):
                _validate_timeouts(10, oversized_integer)

    def test_scan_rejects_boolean_redirect_limit_before_network_access(self):
        with self.assertRaisesRegex(ValueError, "must be an integer"):
            scan("https://example.test/", max_redirects=True)


class DestinationSafetyTests(unittest.TestCase):
    @patch("webguard.scanner.socket.getaddrinfo", return_value=addrinfo("127.0.0.1"))
    def test_blocks_loopback_by_default(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("localhost", allow_private=False)

    @patch("webguard.scanner.socket.getaddrinfo", return_value=addrinfo("10.0.0.8"))
    def test_blocks_private_ipv4_by_default(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("internal.example", allow_private=False)

    @patch(
        "webguard.scanner.socket.getaddrinfo",
        return_value=addrinfo("93.184.216.34"),
    )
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

    @patch(
        "webguard.scanner.socket.getaddrinfo",
        return_value=addrinfo("93.184.216.34") + addrinfo("10.0.0.8"),
    )
    def test_rejects_mixed_public_and_private_dns_answers(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("mixed.example", allow_private=False)

    @patch(
        "webguard.scanner.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 0, 0, 0))
        ],
    )
    def test_blocks_ipv4_mapped_ipv6_loopback_by_default(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("mapped-loopback.example", allow_private=False)

    @patch(
        "webguard.scanner.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%eth0", 0, 0, 0))
        ],
    )
    def test_blocks_ipv6_link_local_with_zone_id_by_default(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("link-local.example", allow_private=False)

    @patch(
        "webguard.scanner.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700:4700::1111", 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00::1", 0, 0, 0)),
        ],
    )
    def test_rejects_mixed_public_and_private_ipv6_dns_answers(self, _mock_dns):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            _check_destination("mixed-ipv6.example", allow_private=False)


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


if __name__ == "__main__":
    unittest.main()
