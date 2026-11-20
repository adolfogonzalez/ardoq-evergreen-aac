import ipaddress
import logging
import queue
import socket
import threading
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple, cast

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_B2BI
from ardoq_sync.utils.security import (
    PLATFORM_SERVICE_ADDRESSES,
    normalize_ascii_hostname,
    sanitize_for_log,
)

# Bounds each table read; a larger table fails the source rather than filling memory.
MAX_B2BI_ROWS_PER_TABLE = 100_000
# Backends that open a local file rather than a database server.
FILE_DATABASE_BACKENDS = frozenset({"sqlite"})
# The databases Sterling B2Bi runs on; anything else is not a B2Bi database.
B2BI_DATABASE_BACKENDS = frozenset({"db2", "ibm_db_sa", "oracle", "mssql", "postgresql", "mysql"})
# Driver options that redirect the connection elsewhere, read local files or run a
# raw driver string the checks here cannot see.
UNSAFE_URL_OPTIONS = frozenset(
    {
        "odbc_connect",
        "options",
        "host",
        "hostaddr",
        "unix_socket",
        "passfile",
        "service",
        "servicefile",
        "allow_local_infile",
        "allowloadlocalinfile",
        "local_infile",
        "read_default_file",
        "sslkey",
        "ssl_key",
        "sslcert",
        "wallet_location",
        "sslclientkeystoredb",
    }
)
# Explicit allowlist of safe connection URL query options.
ALLOWED_URL_OPTIONS = frozenset(
    {
        "driver",
        "encrypt",
        "trustservercertificate",
        "ssl",
        "sslmode",
        "sslrootcert",
        "sslcrl",
        "charset",
        "encoding",
        "connect_timeout",
        "login_timeout",
        "read_timeout",
        "write_timeout",
        "timeout",
        "tcp_connect_timeout",
        "connecttimeout",
        "application_name",
        "app",
        "service_name",
        "sid",
        "currentschema",
    }
)
# Values of an allowed option that send the session in clear text or stop the
# driver checking the server's certificate.
_CLEARTEXT_OPTION_VALUES = {
    "sslmode": frozenset({"disable", "allow", "prefer"}),
    "encrypt": frozenset({"no", "false", "optional", "off", "0"}),
    "trustservercertificate": frozenset({"yes", "true", "on", "1"}),
    "ssl": frozenset({"false", "no", "off", "0"}),
}
# PostgreSQL drivers that hand the URL's options to libpq. The other databases'
# drivers have no one option with one meaning, so whether an unset option means
# TLS is left to the driver and the server.
_LIBPQ_DRIVERS = frozenset({"psycopg2", "psycopg"})
# CA/CRL verification options name installed trust-store filenames, never paths.
_PATH_URL_OPTIONS = ("sslrootcert", "sslcrl")
_SAFE_ODBC_DRIVER = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _+-()."
_IPV6_METADATA_NETWORKS = (ipaddress.ip_network("fd00:ec2::/32"),)
CONNECT_TIMEOUT_SECONDS = 30
# The longest one metadata query may run. The tables read are small.
STATEMENT_TIMEOUT_SECONDS = 120
# Constant statements, formatted only with the integer above.
_SESSION_TIMEOUT_STATEMENTS = {
    "postgresql": "SET statement_timeout = {milliseconds}",
    "mysql": "SET SESSION MAX_EXECUTION_TIME = {milliseconds}",
}
# Each driver's own connect-timeout argument; others keep their driver default.
_CONNECT_TIMEOUT_ARGUMENTS = {
    "postgresql": "connect_timeout",
    "mysql": "connect_timeout",
    "mssql": "timeout",
    "oracle": "tcp_connect_timeout",
    "ibm_db_sa": "ConnectTimeout",
    # The same driver under the name a "db2+ibm_db://" URL gives its backend.
    "db2": "ConnectTimeout",
}
# Cloud metadata services and multicast/in-cluster zones. Corporate *.corp.internal
# names stay allowed because the B2Bi database normally runs on the private network.
METADATA_HOSTS = frozenset(
    {"metadata", "metadata.google.internal", "metadata.goog", "instance-data.ec2.internal"}
)
_DISALLOWED_HOST_SUFFIXES = (".localhost", ".local", ".svc", ".cluster")

DEPTH_ADAPTER = 0
DEPTH_BUSINESS_PROCESS = 1
DEPTH_TRADING_PARTNER = 2
DEPTH_MAP = 3


class _Extraction(NamedTuple):
    """One read-only projection of a B2Bi metadata table."""

    description: str
    sql: str
    id_prefix: str
    depth: int
    resource_type: str
    name_column: str
    default_name: str
    extra_column: str
    extra_field: str
    extra_default: str


# All statements are fixed, read-only projections with no interpolated input.
_EXTRACTIONS = (
    _Extraction(
        description="Adapters",
        sql="SELECT SERVICE_NAME, SERVICE_TYPE FROM SI_SERVICE_INSTANCE",
        id_prefix="b2bi-adapter-",
        depth=DEPTH_ADAPTER,
        resource_type="B2BiAdapter",
        name_column="SERVICE_NAME",
        default_name="UnknownAdapter",
        extra_column="SERVICE_TYPE",
        extra_field="protocol_type",
        extra_default="UnknownProtocol",
    ),
    _Extraction(
        description="Business Processes",
        sql="SELECT NAME, DEFAULT_VERSION FROM WFD",
        id_prefix="b2bi-bp-",
        depth=DEPTH_BUSINESS_PROCESS,
        resource_type="B2BiBusinessProcess",
        name_column="NAME",
        default_name="UnknownBP",
        extra_column="DEFAULT_VERSION",
        extra_field="version",
        extra_default="1",
    ),
    _Extraction(
        description="Trading Partners",
        sql="SELECT PROFILE_NAME, IDENTIFIER FROM TP_PROFILE",
        id_prefix="b2bi-tp-",
        depth=DEPTH_TRADING_PARTNER,
        resource_type="B2BiTradingPartner",
        name_column="PROFILE_NAME",
        default_name="UnknownPartner",
        extra_column="IDENTIFIER",
        extra_field="identity",
        extra_default="",
    ),
    _Extraction(
        description="Translation Maps",
        sql="SELECT MAP_NAME, DESCRIPTION FROM MAP_VERSION",
        id_prefix="b2bi-map-",
        depth=DEPTH_MAP,
        resource_type="B2BiDataMap",
        name_column="MAP_NAME",
        default_name="UnknownMap",
        extra_column="DESCRIPTION",
        extra_field="description",
        extra_default="",
    ),
)


def validated_connection_url(raw: str) -> Any:
    """``B2BI_DB_CONNECTION_STRING`` as a SQLAlchemy URL, or ConfigurationError.

    Only the databases B2Bi runs on are accepted, with a named server. A loopback,
    link-local, unspecified, multicast or reserved address, a non-dotted IPv4 form
    the resolver would still accept (``2852039166`` is the cloud metadata
    address), and an internal name are refused, as ``validate_url`` refuses them;
    so are driver options that redirect the connection or read local files.
    Private addresses stay allowed, because the B2Bi database normally sits on the
    corporate network. The messages never repeat the string, which holds the
    password.
    """
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError

    if not raw or "\\" in raw or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in raw):
        raise ConfigurationError("B2BI_DB_CONNECTION_STRING is not a database URL.")
    try:
        url = make_url(raw)
    except (ArgumentError, ValueError) as e:
        raise ConfigurationError("B2BI_DB_CONNECTION_STRING is not a database URL.") from e
    if url.get_backend_name() in FILE_DATABASE_BACKENDS:
        raise ConfigurationError("B2BI_DB_CONNECTION_STRING may not name a file database.")
    if url.get_backend_name() not in B2BI_DATABASE_BACKENDS:
        raise ConfigurationError(
            "B2BI_DB_CONNECTION_STRING must name a DB2, Oracle, SQL Server, PostgreSQL or "
            "MySQL database."
        )
    raw_host = url.host or ""
    if not raw_host or any(ch.isspace() for ch in raw_host):
        raise ConfigurationError("B2BI_DB_CONNECTION_STRING must name the database server.")
    normalised_host = _check_host(raw_host.strip("[]"))
    options = {str(key).lower(): value for key, value in url.query.items()}
    _check_options(options)
    url = url.set(host=normalised_host)
    if (
        url.get_backend_name() == "postgresql"
        and url.get_driver_name() in _LIBPQ_DRIVERS
        and "sslmode" not in options
    ):
        # libpq's own default is "prefer", which falls back to clear text: the
        # mode refused above when it is written out.
        url = url.update_query_dict({"sslmode": "require"})
    return url


def _is_unsafe_ip(address: Any) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if any(address in net for net in _IPV6_METADATA_NETWORKS):
            return True
        if address.ipv4_mapped is not None:
            return _is_unsafe_ip(address.ipv4_mapped)
        if address.sixtofour is not None:
            return _is_unsafe_ip(address.sixtofour)
        if address.teredo is not None:
            return _is_unsafe_ip(address.teredo[0]) or _is_unsafe_ip(address.teredo[1])
    return bool(
        address in PLATFORM_SERVICE_ADDRESSES
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    )


def _check_host(host: str) -> str:
    if not host:
        raise ConfigurationError("B2BI_DB_CONNECTION_STRING must name the database server.")
    host = normalize_ascii_hostname(host, "B2BI_DB_CONNECTION_STRING").rstrip(".")
    if host == "localhost" or host.endswith(_DISALLOWED_HOST_SUFFIXES):
        raise ConfigurationError("B2BI_DB_CONNECTION_STRING may not name a local or cluster host.")
    if host in METADATA_HOSTS:
        raise ConfigurationError("B2BI_DB_CONNECTION_STRING may not name a metadata service.")
    try:
        address: Any = ipaddress.ip_address(host)
    except ValueError:
        try:
            packed = socket.inet_aton(host)
        except (OSError, ValueError):
            if "." not in host:
                raise ConfigurationError(
                    "B2BI_DB_CONNECTION_STRING must use a fully qualified "
                    "host name or dotted-quad IP."
                ) from None
            return host
        if str(ipaddress.IPv4Address(packed)) != host:
            raise ConfigurationError(
                "B2BI_DB_CONNECTION_STRING must give an IP address in dotted-quad form."
            ) from None
        address = ipaddress.IPv4Address(packed)
    if _is_unsafe_ip(address):
        raise ConfigurationError(
            "B2BI_DB_CONNECTION_STRING may not name a loopback or link-local address."
        )
    return host


def _option_values(raw: object) -> Tuple[object, ...]:
    """The values one query option carries: a repeated option arrives as a tuple."""
    return tuple(cast(Tuple[object, ...], raw)) if isinstance(raw, tuple) else (raw,)


def _check_options(options: Dict[str, Any]) -> None:
    unsafe = sorted(UNSAFE_URL_OPTIONS.intersection(options))
    if unsafe:
        raise ConfigurationError(
            f"B2BI_DB_CONNECTION_STRING may not set the driver option(s) {unsafe}."
        )
    disallowed = sorted(set(options) - ALLOWED_URL_OPTIONS)
    if disallowed:
        raise ConfigurationError(
            f"B2BI_DB_CONNECTION_STRING may not set the driver option(s) {disallowed}."
        )
    for key, refused in _CLEARTEXT_OPTION_VALUES.items():
        for value in _option_values(options.get(key)):
            if isinstance(value, str) and value.strip().lower() in refused:
                raise ConfigurationError(
                    f"B2BI_DB_CONNECTION_STRING option {key} may not turn off TLS "
                    "or the check of the server's certificate."
                )
    if "driver" in options:
        for drv in _option_values(options["driver"]):
            if (
                not isinstance(drv, str)
                or not drv.strip()
                or len(drv) > 128
                or any(ch not in _SAFE_ODBC_DRIVER for ch in drv)
            ):
                raise ConfigurationError(
                    "B2BI_DB_CONNECTION_STRING driver must be an installed "
                    "ODBC driver name, not a file path."
                )
    for key in _PATH_URL_OPTIONS:
        for value in _option_values(options.get(key)):
            if isinstance(value, str) and (
                ".." in value
                or "/" in value
                or "\\" in value
                or value.startswith("~")
                or ":" in value
            ):
                raise ConfigurationError(
                    f"B2BI_DB_CONNECTION_STRING option {key} may not name a filesystem path."
                )


def apply_statement_timeout(backend: str, dbapi_connection: Any) -> None:
    """Asks the database itself to stop a statement after STATEMENT_TIMEOUT_SECONDS,
    in the way its driver documents; other backends rely on the connector's own
    deadline (``B2BiConnector._extract``)."""
    milliseconds = STATEMENT_TIMEOUT_SECONDS * 1000
    if backend in _SESSION_TIMEOUT_STATEMENTS:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute(_SESSION_TIMEOUT_STATEMENTS[backend].format(milliseconds=milliseconds))
        finally:
            cursor.close()
    elif backend == "mssql":
        # pyodbc: seconds a statement may run.
        dbapi_connection.timeout = STATEMENT_TIMEOUT_SECONDS
    elif backend == "oracle":
        # python-oracledb: milliseconds a round trip may take.
        dbapi_connection.call_timeout = milliseconds


def connect_arguments(url: Any) -> Dict[str, Any]:
    """The connect timeout in the driver's own argument, where the driver has one."""
    name = _CONNECT_TIMEOUT_ARGUMENTS.get(url.get_backend_name())
    return {name: CONNECT_TIMEOUT_SECONDS} if name else {}


class B2BiConnector(SourceConnector):
    """Reads IBM Sterling B2B Integrator (B2Bi) metadata directly from its database."""

    def __init__(
        self, engine: Any, flags: Any = None, settings: Optional[EngineSettings] = None
    ) -> None:
        super().__init__(source_name="IBM_B2BI", flags=flags, settings=settings)
        self.engine = engine

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_B2BI, default=False):
            return None
        if not active.b2bi_ardoq_workspace_id or not active.b2bi_db_connection_string:
            return None
        import sqlalchemy
        from sqlalchemy import event as sqlalchemy_event

        url = validated_connection_url(active.b2bi_db_connection_string)
        # A pooled connection the database dropped is replaced before a read.
        engine = sqlalchemy.create_engine(
            url, pool_pre_ping=True, connect_args=connect_arguments(url)
        )
        backend = url.get_backend_name()
        log = logging.getLogger(f"{__name__}.B2BiConnector")

        def on_connect(dbapi_connection: Any, _record: Any) -> None:
            try:
                apply_statement_timeout(backend, dbapi_connection)
            except Exception as e:
                # The connector's own deadline still bounds every query.
                log.warning(
                    "Could not set the B2Bi database's statement timeout: %s",
                    sanitize_for_log(e),
                )

        sqlalchemy_event.listen(engine, "connect", on_connect)
        return cls(engine, flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.b2bi_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """B2Bi is synced as a model tree; the flat catalog path is unused."""
        return []

    def close(self) -> None:
        """Releases the database connection pool."""
        super().close()
        if self.engine is None:
            return
        try:
            self.engine.dispose()
        except Exception as e:
            self._log.warning(
                "Could not dispose of the B2Bi connection pool: %s", sanitize_for_log(e)
            )

    def fetch_resource_tree(self) -> List[ResourceNode]:
        self._log.info("Fetching IBM Sterling B2Bi metadata...")
        nodes: List[ResourceNode] = []

        try:
            from sqlalchemy.orm import sessionmaker

            session_factory = sessionmaker(bind=self.engine)
            for extraction in _EXTRACTIONS:
                session = session_factory()
                timed_out = False
                try:
                    self._extract(session, extraction, nodes)
                except TimeoutError:
                    timed_out = True
                    raise
                finally:
                    # Do not close a session whose daemon worker is still blocked in C/JDBC.
                    if not timed_out:
                        session.close()
        except APIError:
            raise
        except Exception as e:
            # Without every table the tree is not the whole landscape.
            self._log.error("Failed to fetch B2Bi data: %s", sanitize_for_log(e))
            raise APIError(f"B2Bi metadata extraction failed: {sanitize_for_log(e)}") from e

        unique_nodes = {node.id: node for node in nodes}
        self._log.info("Built resource tree: %d unique nodes.", len(unique_nodes))
        return list(unique_nodes.values())

    @staticmethod
    def _within_deadline(session: Any, query: Callable[[], Any]) -> Any:
        """``query``'s result, or TimeoutError once it has run for
        STATEMENT_TIMEOUT_SECONDS: no driver setting is needed for this bound. Runs on
        a daemon thread rather than ThreadPoolExecutor so a wedged driver socket cannot
        block interpreter exit via concurrent.futures' atexit join."""
        outcome: "queue.SimpleQueue[Tuple[bool, Any]]" = queue.SimpleQueue()

        def _run() -> None:
            try:
                outcome.put((True, query()))
            except BaseException as exc:  # noqa: BLE001 - forwarded to caller thread
                outcome.put((False, exc))

        worker = threading.Thread(target=_run, name="b2bi-deadline", daemon=True)
        worker.start()
        try:
            ok, payload = outcome.get(timeout=STATEMENT_TIMEOUT_SECONDS)
        except queue.Empty:
            try:
                session.invalidate()
            except Exception as e:
                # The timeout is still raised; the query may run on in the database.
                logging.getLogger(f"{__name__}.B2BiConnector").warning(
                    "Could not invalidate the B2Bi session after a timeout: %s",
                    sanitize_for_log(e),
                )
            raise TimeoutError(f"no answer within {STATEMENT_TIMEOUT_SECONDS} seconds") from None
        if ok:
            return payload
        raise cast(BaseException, payload)

    def _extract(self, session: Any, extraction: _Extraction, nodes: List[ResourceNode]) -> None:
        try:
            from sqlalchemy import text
            from sqlalchemy.orm import Session as SqlAlchemySession

            if isinstance(session, SqlAlchemySession):
                conn = session.connection()
                raw_dbapi = getattr(getattr(conn, "connection", None), "dbapi_connection", None)

                class _RawAbort:
                    @staticmethod
                    def invalidate() -> None:
                        if raw_dbapi is not None and hasattr(raw_dbapi, "close"):
                            raw_dbapi.close()

                rows = self._within_deadline(
                    _RawAbort(),
                    lambda: conn.execute(text(extraction.sql)).fetchmany(
                        MAX_B2BI_ROWS_PER_TABLE + 1
                    ),
                )
            else:
                rows = self._within_deadline(
                    session,
                    lambda: session.execute(text(extraction.sql)).fetchmany(
                        MAX_B2BI_ROWS_PER_TABLE + 1
                    ),
                )
        except Exception as e:
            self._log.error(
                "Failed to query %s: %s",
                sanitize_for_log(extraction.description, 80),
                sanitize_for_log(e),
            )
            raise APIError(
                f"B2Bi metadata extraction failed for {extraction.description}: "
                f"{sanitize_for_log(e)}"
            ) from e
        if len(rows) > MAX_B2BI_ROWS_PER_TABLE:
            raise APIError(
                f"B2Bi {extraction.description} holds more than {MAX_B2BI_ROWS_PER_TABLE} rows."
            )

        for row in rows:
            name = getattr(row, extraction.name_column, None) or extraction.default_name
            extra = getattr(row, extraction.extra_column, None)
            fields: Dict[str, Any] = {
                extraction.extra_field: (
                    str(extra) if extra is not None else extraction.extra_default
                )
            }
            nodes.append(
                ResourceNode(
                    id=f"{extraction.id_prefix}{name}",
                    name=str(name),
                    depth=extraction.depth,
                    source=self.source_name,
                    resource_type=extraction.resource_type,
                    extra_fields=fields,
                )
            )
