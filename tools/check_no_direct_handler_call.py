import argparse
import ast
import sys
from pathlib import Path

DICT_LOOKUP_METHODS = {"get", "pop", "setdefault", "items", "keys", "values"}


def scan_file(path: Path) -> tuple[list[str], list[str]]:
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [], [f"{path}: cannot read file ({exc})"]

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return [], [f"{path}:{exc.lineno}: syntax error ({exc.msg})"]

    violations: list[str] = []
    warnings: list[str] = []

    for node in ast.walk(tree):
        # رصد الوصول المباشر عبر الفهرسة: TOOL_HANDLERS["..."]
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            if node.value.id == "TOOL_HANDLERS":
                violations.append(
                    f"{path}:{node.lineno}: direct subscript access to TOOL_HANDLERS"
                )

        # رصد الاستدعاء المباشر عبر دوال القاموس: TOOL_HANDLERS.get(...)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "TOOL_HANDLERS"
                and node.func.attr in DICT_LOOKUP_METHODS
            ):
                violations.append(
                    f"{path}:{node.lineno}: direct lookup on TOOL_HANDLERS.{node.func.attr}()"
                )

        # رصد تمرير TOOL_HANDLERS كوسيط أو تفكيكها عبر **TOOL_HANDLERS
        if isinstance(node, ast.Call):
            for arg in node.args:
                if isinstance(arg, ast.Name) and arg.id == "TOOL_HANDLERS":
                    violations.append(
                        f"{path}:{node.lineno}: passing TOOL_HANDLERS directly to call"
                    )
            for kw in node.keywords:
                if (
                    kw.arg is None
                    and isinstance(kw.value, ast.Name)
                    and kw.value.id == "TOOL_HANDLERS"
                ):
                    violations.append(
                        f"{path}:{node.lineno}: unpacking **TOOL_HANDLERS in call"
                    )

        # رصد نسخ مرجع TOOL_HANDLERS في متغير آخر (إسناد عادي، معلّق، أو تعبير :=)
        if isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Name) and node.value.id == "TOOL_HANDLERS":
                violations.append(
                    f"{path}:{node.lineno}: aliasing TOOL_HANDLERS to another variable"
                )
        elif isinstance(node, ast.AnnAssign):
            if (
                node.value is not None
                and isinstance(node.value, ast.Name)
                and node.value.id == "TOOL_HANDLERS"
            ):
                violations.append(
                    f"{path}:{node.lineno}: annotated aliasing of TOOL_HANDLERS"
                )
        elif isinstance(node, ast.NamedExpr):
            if isinstance(node.value, ast.Name) and node.value.id == "TOOL_HANDLERS":
                violations.append(
                    f"{path}:{node.lineno}: walrus aliasing of TOOL_HANDLERS"
                )

    return violations, warnings


def collect_python_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()

    for target in paths:
        if not target.exists():
            continue
        candidates = [target] if target.is_file() else sorted(target.rglob("*.py"))
        for py_file in candidates:
            if py_file.suffix != ".py":
                continue
            if py_file.name.startswith("test_") or py_file.name == "check_no_direct_handler_call.py":
                continue
            resolved = py_file.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(py_file)

    return files


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Static AST check for direct access to TOOL_HANDLERS outside the gateway."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        default=[Path("tools")],
        help="Files or directories to scan (default: tools)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    violations: list[str] = []
    warnings: list[str] = []

    for py_file in collect_python_files(args.paths):
        file_violations, file_warnings = scan_file(py_file)
        violations.extend(file_violations)
        warnings.extend(file_warnings)

    for warning in warnings:
        print(f"GATEWAY_SCAN_WARNING: {warning}", file=sys.stderr)

    if violations:
        for item in violations:
            print(f"GATEWAY_BYPASS_VIOLATION: {item}")
        return 1

    print("NO_DIRECT_HANDLER_CALLS_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
