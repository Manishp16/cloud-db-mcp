from dataclasses import dataclass

import sqlglot
from sqlglot import exp

FORBIDDEN_EXPRESSIONS = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.TruncateTable,
    exp.Grant,
    exp.Revoke,
    exp.Copy,
    exp.Command,
    exp.Lock,
    exp.Merge,
)

FORBIDDEN_FUNCTIONS = {
    "pg_sleep",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "lo_import",
    "lo_export",
    "dblink",
    "dblink_exec",
    "pg_terminate_backend",
    "pg_cancel_backend",
}

BLOCKED_TABLES = {"pg_shadow", "pg_authid", "pg_roles", "pg_user"}
BLOCKED_SCHEMAS = {"pg_catalog", "information_schema"}


@dataclass(frozen=True)
class SQLValidationResult:
    allowed: bool
    reason: str
    normalized_sql: str | None = None


def validate_and_rewrite_sql(
    raw_sql: str,
    max_rows: int = 100,
    allow_system_catalogs: bool = False,
) -> SQLValidationResult:
    if not raw_sql or not raw_sql.strip():
        return SQLValidationResult(False, "Empty SQL query.")

    try:
        statements = sqlglot.parse(raw_sql, read="postgres")
    except sqlglot.errors.ParseError as exc:
        return SQLValidationResult(False, f"SQL parse error (fail-closed): {exc}")

    if len(statements) != 1 or statements[0] is None:
        return SQLValidationResult(
            False, "Only a single SQL statement is allowed (multi-statement blocked)."
        )

    tree = statements[0]

    if not isinstance(tree, (exp.Select, exp.Union, exp.Subquery)):
        return SQLValidationResult(
            False, f"Statement type '{type(tree).__name__}' is not read-only."
        )

    for node in tree.walk():
        if isinstance(node, FORBIDDEN_EXPRESSIONS):
            return SQLValidationResult(
                False, f"Forbidden SQL operation detected: {type(node).__name__}"
            )

        if isinstance(node, exp.Into):
            return SQLValidationResult(False, "SELECT ... INTO is forbidden.")

        if isinstance(node, exp.Anonymous):
            fn_name = (node.name or "").lower()
            if fn_name in FORBIDDEN_FUNCTIONS:
                return SQLValidationResult(False, f"Forbidden function: {fn_name}")

        if isinstance(node, exp.Func):
            fn_name = node.sql_name().lower()
            if fn_name in FORBIDDEN_FUNCTIONS:
                return SQLValidationResult(False, f"Forbidden function: {fn_name}")

        if isinstance(node, exp.Table):
            schema_name = (node.db or "").lower()
            table_name = (node.name or "").lower()
            if table_name in BLOCKED_TABLES:
                return SQLValidationResult(
                    False, f"Access to sensitive table '{table_name}' is blocked."
                )
            if not allow_system_catalogs and schema_name in BLOCKED_SCHEMAS:
                return SQLValidationResult(
                    False, f"Direct queries against '{schema_name}' are blocked."
                )

    existing_limit = tree.args.get("limit")
    if existing_limit is None:
        tree = tree.limit(max_rows)
    else:
        try:
            limit_val = int(existing_limit.expression.name)
            if limit_val > max_rows:
                tree = tree.limit(max_rows)
        except (AttributeError, ValueError):
            tree = tree.limit(max_rows)

    return SQLValidationResult(
        allowed=True,
        reason="Passed AST read-only validation.",
        normalized_sql=tree.sql(dialect="postgres"),
    )
