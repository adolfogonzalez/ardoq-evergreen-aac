import json
import unittest

from ardoq_sync.utils.optional_imports import optional


class TestOptional(unittest.TestCase):
    def test_returns_an_installed_module_or_attribute(self):
        self.assertIs(optional("json"), json)
        self.assertIs(optional("json", "dumps"), json.dumps)

    def test_returns_none_for_a_missing_module_or_attribute(self):
        self.assertIsNone(optional("ardoq_sync_no_such_sdk"))
        self.assertIsNone(optional("ardoq_sync_no_such_sdk.sub", "Client"))
        self.assertIsNone(optional("json", "NoSuchClient"))


if __name__ == "__main__":
    unittest.main()
