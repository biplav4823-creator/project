import ast
import math
from typing import Any

from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry

# Resource limits


class ForbiddenConstructError(ValueError, TypeError):
    """Dual contract: signals both invalid type (TypeError) and invalid value (ValueError).
    Raised for forbidden AST constructs (attribute access, including attribute
    calls)."""


MAX_INPUT_LENGTH = 10000
MAX_AST_NODES = 1000
MAX_EXPONENT = 10000
MAX_RESULT_MAGNITUDE = 1e308


class _NodeCounter(ast.NodeVisitor):
    """Count AST nodes to prevent complexity DoS."""

    def __init__(self):
        self.count = 0

    def visit(self, node):
        stack = [node]
        while stack:
            current = stack.pop()
            self.count += 1
            if self.count > MAX_AST_NODES:
                raise ValueError(
                    f"Expression too complex (max {MAX_AST_NODES} AST nodes)"
                )
            stack.extend(ast.iter_child_nodes(current))


def _eval_constant(node):
    """Safely evaluate a constant expression, return None if not constant."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
        left = _eval_constant(node.left)
        right = _eval_constant(node.right)
        if left is not None and right is not None:
            try:
                return left**right
            except (TypeError, ZeroDivisionError, OverflowError, ValueError):
                return None
    if isinstance(node, ast.BinOp) and isinstance(
        node.op, (ast.Mult, ast.Add, ast.Sub, ast.Div, ast.FloorDiv, ast.Mod)
    ):
        left = _eval_constant(node.left)
        right = _eval_constant(node.right)
        if left is not None and right is not None:
            try:
                if isinstance(node.op, ast.Mult):
                    return left * right
                elif isinstance(node.op, ast.Add):
                    return left + right
                elif isinstance(node.op, ast.Sub):
                    return left - right
                elif isinstance(node.op, ast.Div):
                    return left / right
                elif isinstance(node.op, ast.FloorDiv):
                    return left // right
                elif isinstance(node.op, ast.Mod):
                    return left % right
            except (TypeError, ZeroDivisionError, OverflowError, ValueError):
                return None
    if isinstance(node, ast.UnaryOp):
        operand = _eval_constant(node.operand)
        if operand is not None:
            try:
                if isinstance(node.op, ast.USub):
                    return -operand
                elif isinstance(node.op, ast.UAdd):
                    return +operand
            except (TypeError, OverflowError, ValueError):
                return None
    return None


class _ExponentChecker(ast.NodeVisitor):
    """Check for excessively large exponent values."""

    def visit_BinOp(self, node):
        if isinstance(node.op, ast.Pow):
            # Check if exponent evaluates to a large constant
            exp_val = _eval_constant(node.right)
            if (
                exp_val is not None
                and isinstance(exp_val, (int, float))
                and abs(exp_val) > MAX_EXPONENT
            ):
                raise ValueError(f"Exponent too large (max {MAX_EXPONENT})")
            # Also check left side for huge base with large exponent
            base_val = _eval_constant(node.left)
            if (
                base_val is not None
                and exp_val is not None
                and isinstance(base_val, (int, float))
                and isinstance(exp_val, (int, float))
                and abs(base_val) > 1000
                and abs(exp_val) > 100
            ):
                raise ValueError("Base and exponent too large")
        self.generic_visit(node)


def _eval_safe(expression: str) -> float:
    # Input length cap
    if len(expression) > MAX_INPUT_LENGTH:
        raise ValueError(f"Expression too long (max {MAX_INPUT_LENGTH} chars)")

    allowed = {"abs": abs, "round": round, "min": min, "max": max, "pow": pow}
    allowed.update(
        {
            k: getattr(math, k)
            for k in [
                "sqrt",
                "sin",
                "cos",
                "tan",
                "asin",
                "acos",
                "atan",
                "atan2",
                "log",
                "log10",
                "log2",
                "exp",
                "ceil",
                "floor",
                "pi",
                "e",
                "degrees",
                "radians",
                "sinh",
                "cosh",
                "tanh",
            ]
        }
    )

    # Parse and validate AST
    tree = ast.parse(expression, "<calc>", "eval")

    # Check node count
    counter = _NodeCounter()
    counter.visit(tree)

    # Check exponent magnitudes
    exp_checker = _ExponentChecker()
    exp_checker.visit(tree)

    # Block attribute access (prevents dunder traversal gadgets)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            raise ForbiddenConstructError("Attribute access not allowed")

    # Check names
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id not in allowed:
                raise ValueError(f"Disallowed name: {node.id}")
        elif isinstance(node, ast.Call):
            # Prevent function calls to non-allowed names
            if isinstance(node.func, ast.Name):
                if node.func.id not in allowed:
                    raise ValueError(f"Disallowed function call: {node.func.id}")
            elif isinstance(node.func, ast.Attribute):
                raise ForbiddenConstructError("Attribute access not allowed")

    code = compile(tree, "<calc>", "eval")
    result = eval(code, {"__builtins__": {}}, allowed)

    # Result magnitude cap
    if isinstance(result, (int, float)):
        if abs(result) > MAX_RESULT_MAGNITUDE:
            raise ValueError(f"Result magnitude too large (max {MAX_RESULT_MAGNITUDE})")
        if isinstance(result, float) and (math.isinf(result) or math.isnan(result)):
            raise ValueError("Result is infinite or NaN")

    return result


def add(arguments: dict) -> Any:
    return sum(arguments.get("values", []))


def subtract(arguments: dict) -> Any:
    values = arguments.get("values", [])
    if not values:
        return 0
    return values[0] - sum(values[1:])


def multiply(arguments: dict) -> Any:
    result = 1
    for v in arguments.get("values", []):
        result *= v
    return result


def divide(arguments: dict) -> Any:
    values = arguments.get("values", [])
    if not values:
        raise ValueError("At least one value required")
    result = values[0]
    for v in values[1:]:
        if v == 0:
            raise ZeroDivisionError("Division by zero")
        result /= v
    return result


def power(arguments: dict) -> Any:
    base = arguments.get("base", 0)
    exp = arguments.get("exponent", 1)
    # Apply same exponent limit
    if abs(exp) > MAX_EXPONENT:
        raise ValueError(f"Exponent too large (max {MAX_EXPONENT})")
    if abs(base) > 1000 and abs(exp) > 100:
        raise ValueError("Base and exponent too large")
    result = base**exp
    if abs(result) > MAX_RESULT_MAGNITUDE:
        raise ValueError(f"Result magnitude too large (max {MAX_RESULT_MAGNITUDE})")
    return result


def evaluate(arguments: dict) -> Any:
    expr = arguments.get("expression", "")
    return _eval_safe(expr)


def register(registry: CapabilityRegistry) -> None:
    registry.register(
        Capability(
            name="calculator.add",
            description="Add numbers",
            input_schema={
                "type": "object",
                "properties": {
                    "values": {"type": "array", "items": {"type": "number"}}
                },
                "required": ["values"],
            },
            output_schema={"type": "number"},
            permissions=[],
            risk="low",
            executor=add,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="calculator.subtract",
            description="Subtract numbers",
            input_schema={
                "type": "object",
                "properties": {
                    "values": {"type": "array", "items": {"type": "number"}}
                },
                "required": ["values"],
            },
            output_schema={"type": "number"},
            permissions=[],
            risk="low",
            executor=subtract,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="calculator.multiply",
            description="Multiply numbers",
            input_schema={
                "type": "object",
                "properties": {
                    "values": {"type": "array", "items": {"type": "number"}}
                },
                "required": ["values"],
            },
            output_schema={"type": "number"},
            permissions=[],
            risk="low",
            executor=multiply,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="calculator.divide",
            description="Divide numbers",
            input_schema={
                "type": "object",
                "properties": {
                    "values": {"type": "array", "items": {"type": "number"}}
                },
                "required": ["values"],
            },
            output_schema={"type": "number"},
            permissions=[],
            risk="low",
            executor=divide,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="calculator.power",
            description="Raise base to exponent",
            input_schema={
                "type": "object",
                "properties": {
                    "base": {"type": "number"},
                    "exponent": {"type": "number"},
                },
                "required": ["base", "exponent"],
            },
            output_schema={"type": "number"},
            permissions=[],
            risk="low",
            executor=power,
            idempotent=True,
        )
    )
    registry.register(
        Capability(
            name="calculator.evaluate",
            description="Evaluate a math expression",
            input_schema={
                "type": "object",
                "properties": {"expression": {"type": "string"}},
                "required": ["expression"],
            },
            output_schema={"type": "number"},
            permissions=[],
            risk="low",
            executor=evaluate,
            idempotent=True,
        )
    )
