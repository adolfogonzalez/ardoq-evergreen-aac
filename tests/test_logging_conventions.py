"""Static checks that src/ and scripts/ follow the logging and audit conventions
in CONTRIBUTING.md."""

import ast
import functools
import re
import unittest
from pathlib import Path
from typing import Iterator, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src" / "ardoq_sync"
# scripts/ runs before the package is installed; it is held to the same rules.
SOURCE_ROOTS = (SRC, REPO_ROOT / "scripts")
ARCHITECTURE_DOC = REPO_ROOT / "docs" / "ardoq_sync_architecture.md"
LOG_METHODS = {"debug", "info", "warning", "error", "critical", "exception"}
EXCEPTION_NAMES = {"e", "err", "error", "exc"}
_LOGGER_TARGET = re.compile(r"(_log|logger|log)$")
_AUDIT_TARGET = re.compile(r"(_audit|audit)$")
_CLASS_LOGGER = re.compile(r"f['\"]\{__name__\}\._*[A-Z]\w*['\"]")
_AUDIT_EVENT = re.compile(r"[a-z_]+(\.([a-z_]+|<\w+>))+")
# Explicit name: under `python -m ardoq_sync.main`, __name__ is "__main__".
_ALLOWED_LOGGER_ARGS = {
    "__name__",
    "AUDIT_LOG_NAME",
    "'ardoq_sync.main'",
    '"ardoq_sync.main"',
}


def _source_files() -> List[Path]:
    return sorted(p for root in SOURCE_ROOTS for p in root.rglob("*.py"))


@functools.lru_cache(maxsize=None)
def _tree(path: Path) -> ast.Module:
    """The parsed module at ``path``. Every check walks the same trees and none
    changes one, so each file is read and parsed once for them all."""
    return ast.parse(path.read_text(encoding="utf-8"))


def _calls() -> Iterator[Tuple[Path, ast.Call]]:
    for path in _source_files():
        for node in ast.walk(_tree(path)):
            if isinstance(node, ast.Call):
                yield path.relative_to(REPO_ROOT), node


def _log_calls():
    for path, node in _calls():
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in LOG_METHODS
            and _is_logger(node.func.value)
            and node.args
        ):
            yield path, node


_ROOT_LOGGERS = frozenset(
    {"logging", "logging.root", "logging.getLogger()", "logging.getLogger(None)"}
)


def _is_root_logger_call(node: ast.Call) -> bool:
    """A log call on the ``logging`` module or on the root logger it hands out."""
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in LOG_METHODS | {"log"}
        and ast.unparse(node.func.value) in _ROOT_LOGGERS
    )


def _is_logger(target: ast.expr) -> bool:
    """A logger attribute or variable, or an inline logging.getLogger(...) call."""
    if isinstance(target, ast.Call):
        return ast.unparse(target.func) == "logging.getLogger"
    return bool(_LOGGER_TARGET.search(ast.unparse(target)))


def _render(part: ast.expr) -> str:
    """One part of an f-string: literal text as written, a placeholder as <expression>."""
    if isinstance(part, ast.Constant):
        return str(part.value)
    if isinstance(part, ast.FormattedValue):
        return f"<{ast.unparse(part.value)}>"
    return f"<{ast.unparse(part)}>"


def _audit_events() -> Iterator[Tuple[Path, int, Optional[str]]]:
    """(path, line, event) for each audit call; f-string parts render as <name>."""
    for path, node in _calls():
        if not (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "log"
            and _AUDIT_TARGET.search(ast.unparse(node.func.value))
            and node.args
        ):
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            yield path, node.lineno, first.value
        elif isinstance(first, ast.JoinedStr):
            yield path, node.lineno, "".join(_render(v) for v in first.values)
        else:
            yield path, node.lineno, None


def _functions() -> Iterator[Tuple[Path, ast.AST]]:
    for path in _source_files():
        for node in ast.walk(_tree(path)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield path.relative_to(REPO_ROOT), node


def _exception_names(function: ast.AST) -> Set[str]:
    """The names a function binds exceptions to (``except X as name``), and the
    conventional ones, so an exception called anything is still caught."""
    bound = {
        node.name
        for node in ast.walk(function)
        if isinstance(node, ast.ExceptHandler) and node.name
    }
    return bound | EXCEPTION_NAMES


def _function_log_calls(function: ast.AST) -> Iterator[ast.Call]:
    for node in ast.walk(function):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in LOG_METHODS
            and _is_logger(node.func.value)
            and node.args
        ):
            yield node


def _builds_text(value: ast.expr) -> bool:
    """An f-string, or a ``.format()`` call: text built before it is logged."""
    return isinstance(value, ast.JoinedStr) or (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and value.func.attr == "format"
    )


def _unsanitised_exceptions(function: ast.AST) -> List[int]:
    """Lines of the function's log calls that pass a caught exception unwrapped."""
    names = _exception_names(function)
    return [
        node.lineno
        for node in _function_log_calls(function)
        for arg in node.args[1:]
        if isinstance(arg, ast.Name) and arg.id in names
    ]


def _prebuilt_templates(function: ast.AST) -> List[int]:
    """Lines that build text into a variable the function then logs as its template."""
    logged = {
        node.args[0].id
        for node in _function_log_calls(function)
        if isinstance(node.args[0], ast.Name)
    }
    lines: List[int] = []
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            targets: List[ast.expr] = list(node.targets)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        else:
            continue
        if (
            node.value is not None
            and _builds_text(node.value)
            and any(isinstance(target, ast.Name) and target.id in logged for target in targets)
        ):
            lines.append(node.lineno)
    return lines


def _module_loggers(tree: ast.Module) -> Set[str]:
    """The names a module binds to a logger at its top level."""
    names: Set[str] = set()
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else []
        if isinstance(node, ast.AnnAssign):
            targets = [node.target]
        value = getattr(node, "value", None)
        if isinstance(value, ast.Call) and ast.unparse(value.func) == "logging.getLogger":
            names |= {target.id for target in targets if isinstance(target, ast.Name)}
    return names


def _foreign_class_loggers(tree: ast.Module) -> List[Tuple[int, str]]:
    """(line, class) of each place a class reads its module's logger, under any
    name it gives it, or gets a logger named after neither itself nor the audit
    trail. A logger a class is handed by the one that owns it is not seen here."""
    module = _module_loggers(tree)
    found: List[Tuple[int, str]] = []
    for cls in (node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)):
        own = f"f'{{__name__}}.{cls.name}'"
        inner = {
            node
            for child in cls.body
            if isinstance(child, ast.ClassDef)
            for node in ast.walk(child)
        }
        for node in ast.walk(cls):
            if node in inner:
                continue
            if isinstance(node, ast.Name) and node.id in module:
                found.append((node.lineno, cls.name))
            elif (
                isinstance(node, ast.Call)
                and ast.unparse(node.func) == "logging.getLogger"
                and node.args
            ):
                arg = ast.unparse(node.args[0])
                if arg != own and arg != "AUDIT_LOG_NAME" and "type(self)" not in arg:
                    found.append((node.lineno, cls.name))
    return sorted(found)


def _interpolates_exception(value: ast.expr, names: Set[str]) -> bool:
    return isinstance(value, ast.JoinedStr) and any(
        isinstance(part, ast.FormattedValue)
        and isinstance(part.value, ast.Name)
        and part.value.id in names
        for part in value.values
    )


class LoggingConventionsTest(unittest.TestCase):
    def test_loggers_are_named_after_module_and_class(self) -> None:
        offenders: List[str] = []
        for path, node in _calls():
            if ast.unparse(node.func) != "logging.getLogger" or not node.args:
                continue
            arg = ast.unparse(node.args[0])
            if (
                arg not in _ALLOWED_LOGGER_ARGS
                and not _CLASS_LOGGER.fullmatch(arg)
                and ("type(self)" not in arg)
            ):
                offenders.append(f"{path}:{node.lineno} {arg}")
        self.assertEqual(offenders, [])

    def test_nothing_logs_through_the_root_logger(self) -> None:
        # logging.error(...) names no module or class and no check above sees it.
        offenders = [
            f"{path}:{node.lineno}" for path, node in _calls() if _is_root_logger_call(node)
        ]
        self.assertEqual(offenders, [], "Log through a named logger, never logging.<level>().")

    def test_a_call_on_the_root_logger_is_caught(self) -> None:
        tree = ast.parse(
            "logging.error('Failed.')\n"
            "logging.getLogger(__name__).info('Ran.')\n"
            "logging.getLogger().error('Failed.')\n"
            "logging.root.warning('Late.')\n"
            "logging.getLogger(None).log(40, 'Failed.')\n"
            "logging.getLogger().addHandler(handler)\n"
        )
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        self.assertEqual(
            sorted({node.lineno for node in calls if _is_root_logger_call(node)}), [1, 3, 4, 5]
        )

    def test_a_class_logs_through_a_logger_named_after_it(self) -> None:
        offenders = [
            f"{path.relative_to(REPO_ROOT)}:{line} {name}"
            for path in _source_files()
            for line, name in _foreign_class_loggers(_tree(path))
        ]
        self.assertEqual(offenders, [], "Log through logging.getLogger(f'{__name__}.ClassName').")

    def test_messages_use_percent_style_arguments(self):
        offenders = [
            f"{path}:{node.lineno}"
            for path, node in _log_calls()
            if isinstance(node.args[0], (ast.JoinedStr, ast.BinOp))
            or (
                isinstance(node.args[0], ast.Call)
                and getattr(node.args[0].func, "attr", "") == "format"
            )
        ]
        self.assertEqual(offenders, [])

    def test_exceptions_are_sanitised_before_logging(self):
        offenders = {
            f"{path}:{line}"
            for path, function in _functions()
            for line in _unsanitised_exceptions(function)
        }
        self.assertEqual(sorted(offenders), [], "Wrap exception arguments in sanitize_for_log().")

    def test_messages_are_not_built_before_they_are_logged(self) -> None:
        # A message formatted into a variable is a new template on every call, so
        # deduplication cannot group it, and it escapes the %-style check above.
        offenders = {
            f"{path}:{line}"
            for path, function in _functions()
            for line in _prebuilt_templates(function)
        }
        self.assertEqual(sorted(offenders), [], "Log a %-style template with arguments.")

    def test_prebuilt_messages_sanitise_exceptions(self) -> None:
        # A message built in a variable and then logged escapes the argument check above.
        offenders: List[str] = []
        for path in _source_files():
            tree = _tree(path)
            for function in ast.walk(tree):
                if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                logged = {
                    node.args[0].id
                    for node in ast.walk(function)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in LOG_METHODS
                    and _is_logger(node.func.value)
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                }
                names = _exception_names(function)
                offenders += [
                    f"{path.relative_to(REPO_ROOT)}:{node.lineno}"
                    for node in ast.walk(function)
                    if isinstance(node, ast.Assign)
                    and _interpolates_exception(node.value, names)
                    and any(
                        isinstance(target, ast.Name) and target.id in logged
                        for target in node.targets
                    )
                ]
        self.assertEqual(offenders, [], "Wrap exceptions in sanitize_for_log().")

    def test_audit_events_are_dotted_lowercase(self):
        offenders = [
            f"{path}:{line} {event or 'non-literal event'}"
            for path, line, event in _audit_events()
            if event is None or not _AUDIT_EVENT.fullmatch(event)
        ]
        self.assertEqual(offenders, [])

    def test_every_audit_event_is_catalogued(self):
        catalogue = ARCHITECTURE_DOC.read_text(encoding="utf-8")
        missing = sorted(
            {event for _, _, event in _audit_events() if event and f"`{event}`" not in catalogue}
        )
        self.assertEqual(missing, [], "Add these events to section 5.10's event catalogue.")


def _function(source: str) -> ast.AST:
    tree = ast.parse(source)
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef))


class TheChecksCatchWhatTheyClaim(unittest.TestCase):
    def test_a_class_logging_through_another_logger_is_caught(self) -> None:
        tree = ast.parse(
            "logger = logging.getLogger(__name__)\n"
            "class Ledger:\n"
            "    def __init__(self):\n"
            "        self._log = logging.getLogger(f'{__name__}.Ledger')\n"
            "        self._other = logging.getLogger(__name__)\n"
            "    def run(self):\n"
            "        logger.info('Ran.')\n"
            "        self._log.info('Ran.')\n"
            "def run():\n"
            "    logger.info('Ran.')\n"
            "class Alias:\n"
            "    def __init__(self):\n"
            "        self._log = logger\n"
            "    def run(self):\n"
            "        self._log.info('Ran.')\n"
        )
        self.assertEqual(
            _foreign_class_loggers(tree), [(5, "Ledger"), (7, "Ledger"), (13, "Alias")]
        )

    def test_an_exception_of_any_name_logged_raw_is_caught(self) -> None:
        function = _function(
            "def f(self):\n"
            "    try:\n"
            "        pass\n"
            "    except ValueError as failure:\n"
            "        self._log.error('Failed: %s', failure)\n"
            "        self._log.error('Failed: %s', sanitize_for_log(failure))\n"
        )
        self.assertEqual(_unsanitised_exceptions(function), [5])

    def test_text_built_into_a_variable_and_logged_is_caught(self) -> None:
        function = _function(
            "def f(self, key):\n"
            "    msg = f'Missing {key}'\n"
            "    self._log.error(msg)\n"
            "    other: str = 'Missing {}'.format(key)\n"
            "    logger.warning(other)\n"
            "    kept = f'not logged {key}'\n"
            "    raise ValueError(kept)\n"
        )
        self.assertEqual(sorted(_prebuilt_templates(function)), [2, 4])
