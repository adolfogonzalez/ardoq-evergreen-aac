"""The bootstrap makes a deployment's masking key, so nobody handles one by
hand (ADR 0061): into Key Vault where the secret is missing, and into the
secret scope the SQL warehouse reads. The key is never printed. Against a fake
Key Vault and a fake workspace; neither was written to."""

import importlib
import io
import json
import re
import unittest
import urllib.error
import urllib.request
from email.message import Message
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlsplit

from test_bootstrap_platform import BootstrapCase, bootstrap, example

# The bootstrap puts its own folder on the path when it is loaded.
masking: Any = importlib.import_module("_bootstrap_masking")

VAULT = "kv-ardoq-sync-dev.vault.azure.net"
SECRET_PATH = "/secrets/masking-key"
SCOPE = "ardoq-sync-masking"
SCOPE_KEY = "masking-key"
VAULT_TOKEN = "fake-vault-token-0123456789"
WORKSPACE_TOKEN = "fake-workspace-token-0123456789"
ENVIRON = {"AZURE_KEY_VAULT_TOKEN": VAULT_TOKEN, "DATABRICKS_TOKEN": WORKSPACE_TOKEN}
HELD = "ab" * 32
KEY = re.compile(r"^[0-9a-f]{64}$")


def masked_example(scope: bool = True) -> Dict[str, Any]:
    document = example()
    document["governance"]["maskingKey"] = {
        "keyVaultSecretId": f"https://{VAULT}{SECRET_PATH}",
    }
    if scope:
        document["databricks"]["readModelMasking"] = {
            "secretScope": SCOPE,
            "secretKey": SCOPE_KEY,
            "unmaskedGroup": "ardoq-sync unmasked",
        }
    return document


def not_found(url: str, code: int = 404) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "Error", Message(), None)


class FakeStores:
    """A Key Vault and a Databricks workspace's secrets, in memory."""

    def __init__(
        self, vault: Optional[str] = None, scopes: Optional[Dict[str, Dict[str, str]]] = None
    ) -> None:
        self.vault = vault
        self.scopes: Dict[str, Dict[str, str]] = scopes if scopes is not None else {}
        self.requests: List[Tuple[str, str]] = []
        self.tokens: Set[Tuple[str, Optional[str]]] = set()
        self.failures: Dict[Tuple[str, str], int] = {}

    def __call__(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        parts = urlsplit(request.full_url)
        method = request.get_method()
        self.requests.append((method, parts.netloc + parts.path))
        self.tokens.add((parts.netloc, request.get_header("Authorization")))
        if parts.scheme != "https" or not timeout:
            raise AssertionError("a request without https or a timeout")
        failure = self.failures.get((method, parts.path))
        if failure is not None:
            raise not_found(request.full_url, failure)
        sent: Dict[str, Any] = json.loads(request.data) if request.data else {}  # type: ignore[arg-type]
        if parts.netloc == VAULT:
            return self._vault(request, parts.path, parts.query, method, sent)
        return self._workspace(request, parts.path, parts.query, sent)

    def _vault(
        self, request: urllib.request.Request, path: str, query: str, method: str, sent: Any
    ) -> io.BytesIO:
        if path != SECRET_PATH or parse_qs(query) != {"api-version": ["7.4"]}:
            raise AssertionError(f"unexpected Key Vault request {path}")
        if method == "PUT":
            self.vault = sent["value"]
        elif self.vault is None:
            raise not_found(request.full_url)
        return io.BytesIO(json.dumps({"value": self.vault, "id": "x"}).encode())

    def _workspace(
        self, request: urllib.request.Request, path: str, query: str, sent: Any
    ) -> io.BytesIO:
        if path == "/api/2.0/secrets/list":
            scope = parse_qs(query)["scope"][0]
            if scope not in self.scopes:
                raise not_found(request.full_url)
            # As the workspace lists them: the names, never a value.
            return io.BytesIO(
                json.dumps({"secrets": [{"key": key} for key in self.scopes[scope]]}).encode()
            )
        if path == "/api/2.0/secrets/scopes/create":
            self.scopes[sent["scope"]] = {}
            return io.BytesIO(b"{}")
        if path == "/api/2.0/secrets/put":
            self.scopes[sent["scope"]][sent["key"]] = sent["string_value"]
            return io.BytesIO(b"")
        raise AssertionError(f"unexpected workspace request {path}")


class MaskingKeyCase(BootstrapCase):
    def command(
        self,
        stores: FakeStores,
        *args: str,
        document: Optional[Dict[str, Any]] = None,
        environ: Optional[Dict[str, str]] = None,
    ) -> int:
        return self.run_config(
            document or masked_example(),
            *(args or ("--ensure-masking-key",)),
            environ=ENVIRON if environ is None else environ,
            opener=stores,  # type: ignore[arg-type]
        )

    def assert_no_key_or_token_was_printed(self, stores: FakeStores) -> None:
        printed = self.out.getvalue() + self.err.getvalue()
        for value in (stores.vault, VAULT_TOKEN, WORKSPACE_TOKEN, HELD):
            if value:
                self.assertNotIn(value, printed)
        self.assertIsNone(re.search(r"[0-9a-f]{64}", printed))


class TestEnsure(MaskingKeyCase):
    def test_a_missing_key_is_made_and_given_to_both(self) -> None:
        stores = FakeStores()
        self.assertEqual(self.command(stores), 0, self.err.getvalue())
        assert stores.vault is not None
        self.assertRegex(stores.vault, KEY)
        self.assertEqual(stores.scopes, {SCOPE: {SCOPE_KEY: stores.vault}})
        self.assertEqual(
            self.out.getvalue().splitlines(),
            [
                "Key Vault: masking key made.",
                "Databricks: the secret scope was created.",
                "Databricks: the scope was given the masking key.",
            ],
        )
        self.assert_no_key_or_token_was_printed(stores)
        # Each token goes to its own store and to no other.
        workspace = urlsplit(str(masked_example()["databricks"]["host"])).netloc
        self.assertEqual(
            stores.tokens,
            {(VAULT, f"Bearer {VAULT_TOKEN}"), (workspace, f"Bearer {WORKSPACE_TOKEN}")},
        )

    def test_two_deployments_never_get_the_same_key(self) -> None:
        first, second = FakeStores(), FakeStores()
        self.command(first)
        self.command(second)
        self.assertNotEqual(first.vault, second.vault)

    def test_a_key_that_is_there_is_kept_and_a_scope_without_one_is_given_it(self) -> None:
        stores = FakeStores(vault=HELD, scopes={SCOPE: {"another": "x"}})
        self.assertEqual(self.command(stores), 0, self.err.getvalue())
        self.assertEqual(stores.vault, HELD)
        self.assertEqual(stores.scopes, {SCOPE: {"another": "x", SCOPE_KEY: HELD}})
        self.assertNotIn(("PUT", VAULT + SECRET_PATH), stores.requests)
        self.assert_no_key_or_token_was_printed(stores)

    def test_run_again_it_changes_nothing(self) -> None:
        stores = FakeStores()
        self.command(stores)
        made = stores.vault
        stores.requests.clear()
        self.out.truncate(0)
        self.assertEqual(self.command(stores), 0)
        self.assertEqual(stores.vault, made)
        self.assertEqual(stores.scopes, {SCOPE: {SCOPE_KEY: made}})
        self.assertEqual({method for method, _ in stores.requests}, {"GET"})
        self.assertIn("left as it is", self.out.getvalue())
        self.assert_no_key_or_token_was_printed(stores)

    def test_a_key_made_now_replaces_what_the_scope_held(self) -> None:
        # The scope's key cannot be read back, so one that outlived its Key
        # Vault secret is replaced with the secret made now.
        stores = FakeStores(scopes={SCOPE: {SCOPE_KEY: "stale"}})
        self.assertEqual(self.command(stores), 0)
        self.assertEqual(stores.scopes[SCOPE][SCOPE_KEY], stores.vault)

    def test_a_secret_that_is_no_masking_key_is_left_and_refused(self) -> None:
        for held in ("not-a-key", "ab" * 31, ""):
            with self.subTest(length=len(held)):
                stores = FakeStores(vault=held)
                self.assertEqual(self.command(stores), 1)
                self.assertEqual((stores.vault, stores.scopes), (held, {}))
                self.assertIn("not a masking key", self.err.getvalue())
                self.assertNotIn("PUT", {method for method, _ in stores.requests})

    def test_without_a_scope_only_key_vault_is_written(self) -> None:
        stores = FakeStores()
        self.assertEqual(
            self.command(
                stores, document=masked_example(scope=False), environ={"AZURE_KEY_VAULT_TOKEN": "t"}
            ),
            0,
            self.err.getvalue(),
        )
        assert stores.vault is not None
        self.assertRegex(stores.vault, KEY)
        self.assertEqual(stores.scopes, {})
        self.assertIn("nothing written", self.out.getvalue())


class TestRotate(MaskingKeyCase):
    def test_a_new_key_is_written_to_both_whatever_they_hold(self) -> None:
        stores = FakeStores(vault=HELD, scopes={SCOPE: {SCOPE_KEY: HELD}})
        self.assertEqual(self.command(stores, "--rotate-masking-key"), 0, self.err.getvalue())
        assert stores.vault is not None
        self.assertRegex(stores.vault, KEY)
        self.assertNotEqual(stores.vault, HELD)
        self.assertEqual(stores.scopes, {SCOPE: {SCOPE_KEY: stores.vault}})
        # The key that is replaced is not read first.
        self.assertNotIn(("GET", VAULT + SECRET_PATH), stores.requests)
        self.assertIn("Key Vault: a new masking key was written.", self.out.getvalue())
        self.assert_no_key_or_token_was_printed(stores)


class TestRepair(MaskingKeyCase):
    """A command that wrote the Key Vault and failed to write the scope leaves
    two keys; the repair writes the scope again from the Key Vault."""

    def disagreeing(self) -> FakeStores:
        stores = FakeStores(vault=HELD, scopes={SCOPE: {SCOPE_KEY: HELD}})
        stores.failures[("POST", "/api/2.0/secrets/put")] = 500
        self.assertEqual(self.command(stores, "--rotate-masking-key"), 1)
        stores.failures.clear()
        self.assertNotEqual(stores.vault, HELD)
        self.assertEqual(stores.scopes[SCOPE][SCOPE_KEY], HELD)
        return stores

    def test_ensuring_leaves_the_two_stores_disagreeing_and_names_the_repair(self) -> None:
        stores = self.disagreeing()
        self.assertEqual(self.command(stores), 0)
        self.assertEqual(stores.scopes[SCOPE][SCOPE_KEY], HELD)
        self.assertIn("--repair-masking-key", self.out.getvalue())

    def test_the_repair_writes_the_scope_again_from_the_key_vault(self) -> None:
        stores = self.disagreeing()
        rotated = stores.vault
        stores.requests.clear()
        self.assertEqual(self.command(stores, "--repair-masking-key"), 0, self.err.getvalue())
        self.assertEqual(stores.vault, rotated)
        self.assertEqual(stores.scopes, {SCOPE: {SCOPE_KEY: rotated}})
        # It makes no key: the Key Vault is read and never written.
        self.assertNotIn(("PUT", VAULT + SECRET_PATH), stores.requests)
        self.assertIn("Databricks: the scope was given the masking key.", self.out.getvalue())
        self.assert_no_key_or_token_was_printed(stores)

    def test_the_repair_makes_a_missing_scope_and_needs_a_key_to_repair_from(self) -> None:
        stores = FakeStores(vault=HELD)
        self.assertEqual(self.command(stores, "--repair-masking-key"), 0, self.err.getvalue())
        self.assertEqual(stores.scopes, {SCOPE: {SCOPE_KEY: HELD}})
        empty = FakeStores(scopes={SCOPE: {SCOPE_KEY: HELD}})
        self.assertEqual(self.command(empty, "--repair-masking-key"), 1)
        self.assertIn("holds no masking key to repair the scope from", self.err.getvalue())
        self.assertIsNone(empty.vault)
        self.assertEqual(empty.scopes, {SCOPE: {SCOPE_KEY: HELD}})

    def test_the_repair_needs_a_scope_to_write(self) -> None:
        stores = FakeStores(vault=HELD)
        document = masked_example(scope=False)
        self.assertEqual(self.command(stores, "--repair-masking-key", document=document), 1)
        self.assertIn("nothing to repair", self.err.getvalue())
        self.assertEqual(stores.requests, [])

    def test_rotating_and_repairing_at_once_is_refused(self) -> None:
        with self.assertRaisesRegex(masking.ConnectivityError, "not both"):
            masking.ensure_masking_key(None, {}, FakeStores(), rotate=True, repair=True)


class TestRefusals(MaskingKeyCase):
    def test_nothing_is_written_without_the_tokens(self) -> None:
        for environ, named in (
            ({}, "AZURE_KEY_VAULT_TOKEN"),
            ({"AZURE_KEY_VAULT_TOKEN": " "}, "AZURE_KEY_VAULT_TOKEN"),
            ({"AZURE_KEY_VAULT_TOKEN": VAULT_TOKEN}, "DATABRICKS_TOKEN"),
        ):
            with self.subTest(environ=sorted(environ)):
                stores = FakeStores()
                self.assertEqual(self.command(stores, environ=environ), 1)
                self.assertIn(named, self.err.getvalue())
                self.assertEqual((stores.requests, stores.vault), ([], None))

    def test_a_deployment_that_names_no_secret_for_the_key_is_told_so(self) -> None:
        stores = FakeStores()
        self.assertEqual(self.command(stores, document=example()), 1)
        self.assertIn("governance.maskingKey is not set", self.err.getvalue())
        self.assertEqual(stores.requests, [])

    def test_a_dry_run_reads_and_writes_nothing(self) -> None:
        for command in ("--ensure-masking-key", "--rotate-masking-key"):
            stores = FakeStores()
            self.assertEqual(self.command(stores, command, "--dry-run"), 0)
            self.assertEqual((stores.requests, stores.vault), ([], None))
        self.assertIn("neither read nor written", self.out.getvalue())

    def test_the_commands_need_a_parameter_file(self) -> None:
        with self.assertRaises(SystemExit):
            self.run_script("--ensure-masking-key")

    def test_a_failure_names_the_store_and_the_status_and_nothing_else(self) -> None:
        for method, path, where in (
            ("GET", SECRET_PATH, "Key Vault secret: HTTP 403"),
            ("PUT", SECRET_PATH, "Key Vault secret: HTTP 403"),
            ("GET", "/api/2.0/secrets/list", "Databricks secret scope: HTTP 403"),
            ("POST", "/api/2.0/secrets/scopes/create", "Databricks secret scope: HTTP 403"),
            ("POST", "/api/2.0/secrets/put", "Databricks secret: HTTP 403"),
        ):
            with self.subTest(method=method, path=path):
                self.err.truncate(0)
                self.err.seek(0)
                stores = FakeStores()
                stores.failures[(method, path)] = 403
                self.assertEqual(self.command(stores), 1)
                self.assertIn(f"The masking key was not made:\n{where}", self.err.getvalue())
                self.assert_no_key_or_token_was_printed(stores)

    def test_a_store_that_answers_not_found_to_a_write_fails_the_command(self) -> None:
        for path in (SECRET_PATH, "/api/2.0/secrets/scopes/create", "/api/2.0/secrets/put"):
            with self.subTest(path=path):
                stores = FakeStores()
                stores.failures[("PUT" if path == SECRET_PATH else "POST", path)] = 404
                self.assertEqual(self.command(stores), 1)
                self.assertIn("HTTP 404", self.err.getvalue())

    def test_an_answer_that_is_not_json_or_too_large_fails_without_being_shown(self) -> None:
        for answer, reason in (
            (b"<html>" + HELD.encode() + b"</html>", "response is not JSON"),
            (b" " * (masking.MAX_SECRET_RESPONSE_BYTES + 1), "response larger than expected"),
        ):
            with self.subTest(reason=reason):

                def opener(request: Any, timeout: float, answer: bytes = answer) -> io.BytesIO:
                    return io.BytesIO(answer)

                code = self.run_config(
                    masked_example(), "--ensure-masking-key", environ=ENVIRON, opener=opener
                )
                self.assertEqual(code, 1)
                self.assertIn(reason, self.err.getvalue())
                self.assertNotIn(HELD, self.err.getvalue())

    def test_only_https_is_spoken(self) -> None:
        with self.assertRaisesRegex(masking.ConnectivityError, "not an https URL"):
            masking._send(  # pyright: ignore[reportPrivateUsage]
                FakeStores(), "GET", "http://example.test/secrets/x", "t", "Key Vault secret"
            )


class TestParameters(MaskingKeyCase):
    """The fields that switch a deployment's masking on, and what they become."""

    def artefacts(self, document: Dict[str, Any]) -> Tuple[str, str]:
        self.assertEqual(self.run_config(document), 0, self.err.getvalue())
        named_values = (self.root / bootstrap.NAMED_VALUES_FILE).read_text(encoding="utf-8")
        tfvars = (self.root / bootstrap.TFVARS_FILE).read_text(encoding="utf-8")
        return named_values, tfvars

    def test_the_key_is_a_key_vault_reference_and_the_rest_are_named_values(self) -> None:
        named_values, tfvars = self.artefacts(masked_example())
        self.assertIn("ARDOQ_MASKING_KEY", named_values)
        self.assertIn(f"https://{VAULT}{SECRET_PATH}", named_values)
        for name in (
            "READ_MODEL_MASKING_SECRET_SCOPE",
            "READ_MODEL_MASKING_SECRET_KEY",
            "READ_MODEL_UNMASKED_GROUP",
        ):
            self.assertIn(name, named_values)
        for variable, value in (
            ("read_model_masking_secret_scope", SCOPE),
            ("read_model_masking_secret_key", SCOPE_KEY),
            ("read_model_unmasked_group", "ardoq-sync unmasked"),
        ):
            self.assertRegex(tfvars, rf'(?m)^{variable}\s+= "{value}"$')

    def test_a_deployment_that_is_not_masked_names_none_of_them(self) -> None:
        named_values, tfvars = self.artefacts(example())
        self.assertNotIn("ARDOQ_MASKING_KEY", named_values)
        self.assertNotIn("READ_MODEL_MASKING", named_values)
        self.assertNotIn("read_model_masking", tfvars)

    def refused(self, document: Dict[str, Any]) -> str:
        self.err.truncate(0)
        self.err.seek(0)
        self.assertEqual(self.run_config(document, "--dry-run"), 1)
        return self.err.getvalue()

    def test_a_lower_environment_alone_is_told_how_its_tenant_is_numbered(self) -> None:
        # The engine never masks the unnumbered tenant, which is priority 4:
        # a parameter file of a DEV or QA tenant alone says so, and how.
        document = masked_example()
        production = document["ardoq"]["environments"].pop("production")
        document["ardoq"]["environments"]["qa"] = production
        message = self.refused(document)
        self.assertIn("ardoq.environments.production.baseUrl is required", message)
        self.assertIn("ARDOQ_BASE_URL_2 and ARDOQ_API_TOKEN_2 (qa)", message)
        self.assertIn("Never give it the unnumbered ARDOQ_BASE_URL", message)
        self.assertIn("Runbook 34", message)
        # A file that names no environment at all is told only what is missing.
        document["ardoq"]["environments"] = {}
        message = self.refused(document)
        self.assertIn("ardoq.environments.production.baseUrl is required", message)
        self.assertNotIn("numbered", message)

    def test_the_scope_the_key_and_the_group_go_together(self) -> None:
        for missing in ("secretScope", "secretKey", "unmaskedGroup"):
            with self.subTest(missing=missing):
                document = masked_example()
                del document["databricks"]["readModelMasking"][missing]
                self.assertIn(
                    "needs secretScope, secretKey and unmaskedGroup together",
                    self.refused(document),
                )

    def test_masked_views_need_the_key_the_sync_masks_with(self) -> None:
        document = masked_example()
        del document["governance"]["maskingKey"]
        self.assertIn("needs governance.maskingKey", self.refused(document))

    def test_the_masking_key_has_a_scope_of_its_own(self) -> None:
        # READ on a scope reads every secret in it.
        for path in (("secretScope",), ("canonical", "secretScope")):
            with self.subTest(path=path):
                document = masked_example()
                holder = document["databricks"]
                for step in path[:-1]:
                    holder = holder.setdefault(step, {})
                reserved = holder.get(path[-1]) or "ardoq-sync"
                holder[path[-1]] = reserved
                document["databricks"]["readModelMasking"]["secretScope"] = reserved
                self.assertIn("must be a scope of its own", self.refused(document))

    def test_the_public_domains_masking_keeps_reach_the_sync_and_the_canonical_job(self) -> None:
        document = masked_example()
        document["governance"]["maskingPublicDomains"] = ["vendor.example", "Docs.Partner.example"]
        named_values, tfvars = self.artefacts(document)
        self.assertIn("ARDOQ_MASKING_PUBLIC_DOMAINS", named_values)
        self.assertIn("vendor.example,Docs.Partner.example", named_values)
        self.assertRegex(
            tfvars,
            r'(?m)^masking_public_domains\s+= \["vendor.example", "Docs.Partner.example"\]$',
        )

    def test_no_public_domain_given_names_none(self) -> None:
        named_values, tfvars = self.artefacts(masked_example())
        self.assertNotIn("ARDOQ_MASKING_PUBLIC_DOMAINS", named_values)
        self.assertNotIn("masking_public_domains", tfvars)

    def test_a_public_domain_of_one_label_or_no_name_is_refused(self) -> None:
        # A top-level domain alone would keep every host under it, and so
        # would a country's public suffix.
        for value in (
            "com",
            "localhost",
            "vendor.example/x",
            "-bad.example",
            "a b.example",
            "co.uk",
            "COM.AU",
            "ac.jp",
        ):
            with self.subTest(value=value):
                document = masked_example()
                document["governance"]["maskingPublicDomains"] = [value]
                self.assertIn("governance.maskingPublicDomains[0]", self.refused(document))
        document = masked_example()
        document["governance"]["maskingPublicDomains"] = [f"d{n}.example" for n in range(201)]
        self.assertIn("governance.maskingPublicDomains", self.refused(document))
        # A vendor's domain under a country's suffix is a domain like any other.
        document = masked_example()
        document["governance"]["maskingPublicDomains"] = ["vendorfake.co.uk"]
        named_values, _ = self.artefacts(document)
        self.assertIn("vendorfake.co.uk", named_values)

    def test_a_group_or_scope_that_is_no_plain_name_is_refused(self) -> None:
        for name, value in (("unmaskedGroup", "x') OR ('1'='1"), ("secretScope", "sc ope")):
            with self.subTest(name=name):
                document = masked_example()
                document["databricks"]["readModelMasking"][name] = value
                self.assertIn(f"readModelMasking.{name}", self.refused(document))


if __name__ == "__main__":
    unittest.main()
