import unittest

from webguard._version import USER_AGENT, VERSION


class VersionIdentityTests(unittest.TestCase):
    def test_user_agent_matches_reported_tool_version(self):
        self.assertEqual(VERSION, "0.3.0")
        self.assertTrue(USER_AGENT.startswith(f"WebGuard/{VERSION} "))


if __name__ == "__main__":
    unittest.main()
