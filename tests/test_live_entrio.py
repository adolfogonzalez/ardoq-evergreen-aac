"""Opt-in live test of the Entrio client (ADR 0059).

Skipped unless ``ARDOQ_LIVE_ENTRIO_BASE_URL`` and ``ARDOQ_LIVE_ENTRIO_API_KEY``
are set (``docs/testing.md``). Until it has run against a tenant, everything the
client knows of Entrio is what Entrio's API reference documents.

It reads only: it signs in, asks for the cleaned names of the tenant's own
catalogue by two vendor names that are public knowledge, reads the versions
whole, and reads one page of the catalogue. It sends nothing of an estate, and
prints neither the key nor a row of the answer.
"""

import unittest

from _live import ENTRIO_API_KEY, ENTRIO_BASE_URL, have, setting

from ardoq_sync.entrio.client import EntrioApiClient
from ardoq_sync.utils.security import create_session_with_retries, validate_url

requires_entrio = unittest.skipUnless(
    have(ENTRIO_BASE_URL, ENTRIO_API_KEY), f"set {ENTRIO_BASE_URL} and {ENTRIO_API_KEY} to run"
)

# Names anyone may know: nothing of the estate leaves in this test.
PUBLIC_VENDORS = ("Microsoft", "Red Hat")
CLEANED_COLUMNS = {"originalName", "entrioCompanyName"}
VERSION_COLUMNS = {"product", "version"}


@requires_entrio
class LiveEntrio(unittest.TestCase):
    def setUp(self) -> None:
        session = create_session_with_retries()
        self.addCleanup(session.close)
        base_url = validate_url(setting(ENTRIO_BASE_URL), ENTRIO_BASE_URL)
        self.client = EntrioApiClient(session, base_url, setting(ENTRIO_API_KEY))

    def test_cleaned_names_come_back_in_the_documented_shape(self) -> None:
        rows = self.client.clean_names(original_names=PUBLIC_VENDORS)
        for row in rows:
            self.assertLessEqual(CLEANED_COLUMNS, set(row), "a row lacks a documented column")

    def test_the_versions_come_back_in_the_documented_shape(self) -> None:
        # Asked whole: the request names no product.
        for row in self.client.versions():
            self.assertLessEqual(VERSION_COLUMNS, set(row), "a row lacks a documented column")

    def test_a_page_of_the_catalogue_is_a_list_of_vendors(self) -> None:
        page = self.client.catalogue_page(1, limit=5)
        self.assertLessEqual(len(page), 5)
        for vendor in page:
            self.assertIsInstance(vendor, dict)


if __name__ == "__main__":
    unittest.main()
