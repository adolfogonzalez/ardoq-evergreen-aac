import unittest

from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.utils.exceptions import ConfigurationError

BASE = {
    "ARDOQ_API_JWT_ISSUER": "https://login.example.test/tenant/v2.0",
    "ARDOQ_API_JWT_AUDIENCE": "api://ardoq-sync",
    "ARDOQ_API_JWKS_URL": "https://login.example.test/keys",
    "ARDOQ_API_CURSOR_SECRET": "s" * 32,
}


class TestApiSettings(unittest.TestCase):
    def test_defaults(self):
        settings = ApiSettings.from_env(BASE)
        self.assertEqual(settings.idempotency_ttl_seconds, 86_400)
        self.assertEqual(settings.idempotency_lock_seconds, 60)
        self.assertTrue(settings.enforce_rate_limit)
        self.assertFalse(settings.expose_docs)
        self.assertIsNone(settings.redis_url)
        self.assertEqual(
            (settings.host, settings.port, settings.trusted_proxies),
            ("127.0.0.1", 8080, "127.0.0.1"),
        )

    def test_rejections(self):
        cases = {
            "missing": {k: v for k, v in BASE.items() if k != "ARDOQ_API_JWKS_URL"},
            "short secret": {**BASE, "ARDOQ_API_CURSOR_SECRET": "short"},
            "plain http jwks": {**BASE, "ARDOQ_API_JWKS_URL": "http://login.example.test/k"},
            "internal jwks": {**BASE, "ARDOQ_API_JWKS_URL": "https://127.0.0.1/keys"},
            "redis without tls": {**BASE, "ARDOQ_API_REDIS_URL": "redis://cache:6379"},
            "unknown redis auth": {**BASE, "ARDOQ_API_REDIS_AUTH": "token"},
            "entra with a password": {
                **BASE,
                "ARDOQ_API_REDIS_AUTH": "entra",
                "ARDOQ_API_REDIS_URL": "rediss://:key@cache:10000",
            },
            "ttl out of range": {**BASE, "ARDOQ_API_IDEMPOTENCY_TTL_SECONDS": "10"},
            "port not a number": {**BASE, "ARDOQ_API_PORT": "http"},
            "port out of range": {**BASE, "ARDOQ_API_PORT": "70000"},
            "non-numeric": {**BASE, "ARDOQ_API_RATE_LIMIT_PER_MINUTE": "lots"},
            "pack deadline too short": {**BASE, "ARDOQ_API_REVIEW_PACK_SECONDS": "4"},
            "pack deadline too long": {**BASE, "ARDOQ_API_REVIEW_PACK_SECONDS": "301"},
            "pack deadline not whole": {**BASE, "ARDOQ_API_REVIEW_PACK_SECONDS": "7.5"},
        }
        for name, env in cases.items():
            with self.subTest(name):
                with self.assertRaises(ConfigurationError):
                    ApiSettings.from_env(env)

    def test_a_review_pack_is_given_a_minute_unless_the_deployment_says_otherwise(self):
        self.assertEqual(ApiSettings.from_env(BASE).review_pack_seconds, 60)
        for seconds in (5, 300):
            env = {**BASE, "ARDOQ_API_REVIEW_PACK_SECONDS": str(seconds)}
            self.assertEqual(ApiSettings.from_env(env).review_pack_seconds, seconds)

    def test_tls_redis_is_accepted(self):
        url = "rediss://:key@cache:6380/0"
        settings = ApiSettings.from_env({**BASE, "ARDOQ_API_REDIS_URL": url})
        self.assertEqual(settings.redis_url, url)
        self.assertEqual(settings.redis_auth, "password")

    def test_redis_without_a_password_or_with_client_options_is_refused(self):
        # In password mode the URL is the only place the password comes from, and a
        # query can switch the certificate check off.
        for url, problem in (
            ("rediss://cache:6380/0", "must carry a password"),
            ("rediss://user@cache:6380/0", "must carry a password"),
            ("rediss://:key@cache:6380/0?ssl_cert_reqs=none", "query string"),
            ("rediss://:key@cache:6380/0?", "query string"),
        ):
            with self.subTest(url=url), self.assertRaisesRegex(ConfigurationError, problem):
                ApiSettings.from_env({**BASE, "ARDOQ_API_REDIS_URL": url})
        with self.assertRaisesRegex(ConfigurationError, "query string"):
            ApiSettings.from_env(
                {
                    **BASE,
                    "ARDOQ_API_REDIS_URL": "rediss://cache:10000?ssl_cert_reqs=none",
                    "ARDOQ_API_REDIS_AUTH": "entra",
                }
            )

    def test_entra_redis_auth(self):
        settings = ApiSettings.from_env(
            {**BASE, "ARDOQ_API_REDIS_URL": "rediss://cache:10000", "ARDOQ_API_REDIS_AUTH": "Entra"}
        )
        self.assertEqual(settings.redis_auth, "entra")


PRODUCTION = {
    **BASE,
    "ARDOQ_API_REDIS_URL": "rediss://:key@cache:6380/0",
    "ARDOQ_API_DATABRICKS_HOST": "https://adb-1.2.azuredatabricks.net",
    "ARDOQ_API_SYNC_JOB_ID": "4242",
    "ARDOQ_API_SQL_WAREHOUSE_ID": "abc123",
    "ARDOQ_API_UNITY_CATALOG_SCHEMA": "main.ardoq_sync",
    "ARDOQ_API_PURGEABLE_WORKSPACE_IDS": "ws-a, ws_b",
}


class TestProductionSettings(unittest.TestCase):
    def test_development_is_the_default(self):
        settings = ApiSettings.from_env(BASE)
        self.assertFalse(settings.production)
        self.assertEqual(settings.purgeable_workspace_ids, ())
        self.assertEqual(settings.job_poll_seconds, 15)
        self.assertFalse(settings.dev_seeded)

    def test_seeded_data_is_opted_into_and_never_with_production(self):
        # Seeded data was served whenever the host was missing.
        self.assertTrue(ApiSettings.from_env({**BASE, "ARDOQ_API_DEV_SEEDED": "true"}).dev_seeded)
        self.assertFalse(ApiSettings.from_env({**BASE, "ARDOQ_API_DEV_SEEDED": "yes"}).dev_seeded)
        with self.assertRaises(ConfigurationError):
            ApiSettings.from_env({**PRODUCTION, "ARDOQ_API_DEV_SEEDED": "true"})

    def test_production_settings_are_parsed(self):
        settings = ApiSettings.from_env(PRODUCTION)
        self.assertTrue(settings.production)
        self.assertEqual(settings.databricks_host, "https://adb-1.2.azuredatabricks.net")
        self.assertEqual(settings.sync_job_id, 4242)
        self.assertEqual(settings.sql_warehouse_id, "abc123")
        self.assertEqual(settings.unity_catalog_schema, "main.ardoq_sync")
        self.assertEqual(settings.purgeable_workspace_ids, ("ws-a", "ws_b"))

    def test_a_workspace_outside_azure_needs_a_service_principal(self):
        aws = {**PRODUCTION, "ARDOQ_API_DATABRICKS_HOST": "https://dbc-1a2b.cloud.databricks.com"}
        client = {
            "ARDOQ_API_DATABRICKS_CLIENT_ID": " client ",
            "ARDOQ_API_DATABRICKS_CLIENT_SECRET": "s" * 8,
        }
        settings = ApiSettings.from_env({**aws, **client})
        self.assertEqual(settings.databricks_host, "https://dbc-1a2b.cloud.databricks.com")
        self.assertEqual(settings.databricks_client_id, "client")
        self.assertEqual(settings.databricks_client_secret, "s" * 8)
        self.assertNotIn("s" * 8, repr(settings))
        # An Azure workspace may take one too, and needs none.
        self.assertEqual(
            ApiSettings.from_env({**PRODUCTION, **client}).databricks_client_id, "client"
        )
        self.assertIsNone(ApiSettings.from_env(PRODUCTION).databricks_client_id)
        # Without a workspace there is nothing to sign in to.
        self.assertIsNone(ApiSettings.from_env({**BASE, **client}).databricks_client_secret)
        for name, env in {
            "no client": aws,
            "no secret": {**aws, "ARDOQ_API_DATABRICKS_CLIENT_ID": "client"},
            "no id": {**PRODUCTION, "ARDOQ_API_DATABRICKS_CLIENT_SECRET": "s" * 8},
        }.items():
            with self.subTest(name), self.assertRaises(ConfigurationError):
                ApiSettings.from_env(env)

    def test_production_needs_every_setting_and_valid_values(self):
        cases = {
            "no redis": {k: v for k, v in PRODUCTION.items() if k != "ARDOQ_API_REDIS_URL"},
            "no job": {k: v for k, v in PRODUCTION.items() if k != "ARDOQ_API_SYNC_JOB_ID"},
            "other host": {**PRODUCTION, "ARDOQ_API_DATABRICKS_HOST": "https://evil.example"},
            "job not a number": {**PRODUCTION, "ARDOQ_API_SYNC_JOB_ID": "abc"},
            "job zero": {**PRODUCTION, "ARDOQ_API_SYNC_JOB_ID": "0"},
            "warehouse": {**PRODUCTION, "ARDOQ_API_SQL_WAREHOUSE_ID": "a/../b"},
            "schema": {**PRODUCTION, "ARDOQ_API_UNITY_CATALOG_SCHEMA": "main"},
            "workspace": {**PRODUCTION, "ARDOQ_API_PURGEABLE_WORKSPACE_IDS": "ws;1"},
            "poll": {**PRODUCTION, "ARDOQ_API_JOB_POLL_SECONDS": "1"},
            "half configured": {**BASE, "ARDOQ_API_SYNC_JOB_ID": "4242"},
        }
        for name, env in cases.items():
            with self.subTest(name), self.assertRaises(ConfigurationError):
                ApiSettings.from_env(env)
