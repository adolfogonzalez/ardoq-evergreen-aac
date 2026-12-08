import contextlib
import io
import json
import os
import secrets
import subprocess  # noqa: S404
import sys
import unittest
from unittest.mock import patch

from _testsupport import ConfigSandbox

from ardoq_sync.api import server
from ardoq_sync.engine_settings import EngineSettings


class TestWhatTheApiLoads(unittest.TestCase):
    def test_the_app_loads_no_connector_client_and_no_engine(self) -> None:
        # In a process of its own, so this one's imports do not count. The API reads
        # two connector vocabularies through the canonical names it keeps; neither
        # holds a client or makes a request.
        script = (
            "import json, sys\n"
            "import ardoq_sync.api.app\n"
            "vocabulary = ('ardoq_sync.connectors', 'ardoq_sync.connectors.servicenow_records',\n"
            "              'ardoq_sync.connectors.active_placement')\n"
            "engine = ('ardoq_sync.sync.client', 'ardoq_sync.sync.multi_client',\n"
            "          'ardoq_sync.sync.manager', 'ardoq_sync.config',\n"
            "          'ardoq_sync.settings_sources')\n"
            "loaded = sorted(m for m in sys.modules if sys.modules[m] is not None and (\n"
            "    m in engine or (m.startswith('ardoq_sync.connectors') and m not in vocabulary)))\n"
            "print(json.dumps(loaded))\n"
        )
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=120, check=False
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]), [])


class TestLogForwarding(ConfigSandbox):
    def test_without_a_cribl_url_logs_stay_local_and_say_so(self):
        with (
            patch.dict("os.environ", {}, clear=True),
            patch.object(EngineSettings, "load_log_forwarding") as load,
            self.assertLogs("ardoq_sync.api.server", "WARNING") as logs,
        ):
            server.attach_log_forwarding()
        load.assert_not_called()
        self.assertIn("not forwarded to Cribl", logs.output[0])

    def test_the_cribl_settings_come_from_the_api_environment_never_apim(self):
        # Forwarding used to make the API read API Management,
        # whose named values hold every engine secret.
        environment = {
            "CRIBL_INGEST_URL": "https://cribl.example.com:10080",
            "CRIBL_AUTH_TOKEN": "token",
            "CRIBL_LOG_LEVEL": "WARNING",
        }
        with (
            patch.dict("os.environ", environment, clear=True),
            patch("ardoq_sync.engine_settings.SecretsManager") as apim,
            patch.object(server, "attach_cribl_handler") as attach,
        ):
            server.attach_log_forwarding()
        apim.assert_not_called()
        attach.assert_called_once_with("https://cribl.example.com:10080", "token", 30)

    def test_the_command_explains_itself_without_any_setting(self):
        # It read its settings before its arguments, so --help was a traceback.
        out = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            contextlib.redirect_stdout(out),
            self.assertRaises(SystemExit) as stopped,
        ):
            server.main(["--help"])
        self.assertEqual(stopped.exception.code, 0)
        self.assertIn("ardoq-sync-api", out.getvalue())
        self.assertIn("ARDOQ_API_", out.getvalue())

    def test_an_argument_it_does_not_take_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            server.main(["--port", "80"])
        self.assertEqual(stopped.exception.code, 2)

    def test_missing_settings_are_named_and_nothing_is_served(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("uvicorn.run") as run,
            patch.object(server, "setup_root_logger"),
            self.assertLogs("ardoq_sync.api.server", "ERROR") as logs,
        ):
            self.assertEqual(server.main([]), 2)
        run.assert_not_called()
        (record,) = logs.records
        self.assertIn("ARDOQ_API_JWT_ISSUER", record.getMessage())
        self.assertIsNone(record.exc_info)

    def test_a_setting_refused_later_in_start_up_ends_the_same_way(self):
        required = {
            "ARDOQ_API_JWT_ISSUER": "https://login.example.com/tenant/v2.0",
            "ARDOQ_API_JWT_AUDIENCE": "api://ardoq-sync",
            "ARDOQ_API_JWKS_URL": "https://login.example.com/tenant/keys",
            "ARDOQ_API_CURSOR_SECRET": secrets.token_hex(32),
        }
        cases = (
            # Neither a Databricks host nor development mode: the app refuses to be built.
            (required, "ARDOQ_API_DATABRICKS_HOST"),
            # Log forwarding is read first, and refuses a URL that is not HTTPS.
            ({**required, "CRIBL_INGEST_URL": "http://cribl.example.com"}, "CRIBL_INGEST_URL"),
        )
        for environment, named in cases:
            with (
                self.subTest(setting=named),
                patch.dict(os.environ, environment, clear=True),
                patch("uvicorn.run") as run,
                patch.object(server, "setup_root_logger"),
                self.assertLogs("ardoq_sync.api.server", "ERROR") as logs,
            ):
                self.assertEqual(server.main([]), 2)
                run.assert_not_called()
                (record,) = logs.records
                self.assertIn(named, record.getMessage())
                self.assertIsNone(record.exc_info)

    def test_a_plain_install_is_told_which_extra_to_install(self):
        # The module imported the web framework as it loaded, so the command ended
        # in an import error before it could say anything.
        err = io.StringIO()
        with (
            patch.object(server, "missing_api_modules", return_value=["fastapi", "uvicorn"]),
            patch.object(server, "setup_root_logger") as logging_set_up,
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(server.main([]), 1)
        logging_set_up.assert_not_called()
        self.assertIn("needs fastapi, uvicorn", err.getvalue())
        self.assertIn("pip install 'ardoq-sync[api]'", err.getvalue())

    def test_the_modules_checked_for_are_the_ones_the_api_extra_installs(self):
        self.assertEqual(server.missing_api_modules(), [])
        with patch("importlib.util.find_spec", return_value=None):
            self.assertEqual(server.missing_api_modules(), list(server.REQUIRED_MODULES))

    def test_the_command_module_loads_without_the_web_framework(self):
        # A plain install must reach main(): nothing of the api extra at the top.
        import ast
        from pathlib import Path

        tree = ast.parse(Path(server.__file__).read_text(encoding="utf-8"))
        top_level = {
            (node.module if isinstance(node, ast.ImportFrom) else alias.name) or ""
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
        }
        for name in sorted(top_level):
            with self.subTest(module=name):
                self.assertFalse(name.startswith(server.REQUIRED_MODULES + ("starlette",)))
                self.assertNotIn(name, {"ardoq_sync.api.app", "ardoq_sync.api.gateway.auth"})

    def test_the_api_package_never_builds_a_secrets_manager(self):
        import ast
        from pathlib import Path

        package = Path(server.__file__).resolve().parent
        for path in sorted(package.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            with self.subTest(module=path.name):
                self.assertNotIn("SecretsManager", names)


class RuntimeTrustBoundaryTest(unittest.TestCase):
    def test_api_and_mcp_entrypoints_load_no_sync_engine_modules(self) -> None:
        import os
        import subprocess
        import sys
        from pathlib import Path

        repo_src = str(Path(__file__).resolve().parents[1] / "src")
        script = (
            "import json, sys\n"
            "for mod in ("
            "'ardoq_sync.api.app', 'ardoq_sync.api.server', 'ardoq_sync.api.acceptance', "
            "'ardoq_sync.mcp.server', 'ardoq_sync.mcp.http_transport'"
            "):\n"
            "    __import__(mod)\n"
            "forbidden = ("
            "'ardoq_sync.sync.manager', 'ardoq_sync.sync.client', "
            "'ardoq_sync.sync.multi_client', 'ardoq_sync.sync.backup', "
            "'ardoq_sync.main', 'ardoq_sync.migration'"
            ")\n"
            "print(json.dumps([m for m in forbidden if m in sys.modules]))\n"
        )
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONPATH": repo_src},
        )
        self.assertEqual(proc.stdout.strip(), "[]")


if __name__ == "__main__":
    unittest.main()
