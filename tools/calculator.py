import math
from typing import Any
from capabilities.capability import Capability
from capabilities.registry import CapabilityRegistry
from core.errors import classify


def _eval_safe(expression: str) -> float:
    allowed = {"abs": abs, "round": round, "min": min, "max": max, "pow": pow}
    allowed.update({k: getattr(math, k) for k in [
        "sqrt", "sin", "cos", "tan", "asin", "acos", "atan", "atan2",
        "log", "log10", "log2", "exp", "ceil", "floor", "pi", "e",
        "degrees", "radians", "sinh", "cosh", "tanh",
    ]})
    code = compile(expression, "<calc>", "eval")
    for name in code.co_names:
        if name not in allowed:
            raise ValueError(f"Disallowed name: {name}")
    return eval(code, {"__builtins__": {}}, allowed)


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
    return base ** exp


def evaluate(arguments: dict) -> Any:
    expr = arguments.get("expression", "")
    return _eval_safe(expr)


def register(registry: CapabilityRegistry) -> None:
    registry.register(Capability(
        name="calculator.add",
        description="Add numbers",
        input_schema={"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}, "required": ["values"]},
        output_schema={"type": "number"},
        permissions=[],
        risk="low",
        executor=add,
        idempotent=True,
    ))
    registry.register(Capability(
        name="calculator.subtract",
        description="Subtract numbers",
        input_schema={"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}, "required": ["values"]},
        output_schema={"type": "number"},
        permissions=[],
        risk="low",
        executor=subtract,
        idempotent=True,
    ))
    registry.register(Capability(
        name="calculator.multiply",
        description="Multiply numbers",
        input_schema={"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}, "required": ["values"]},
        output_schema={"type": "number"},
        permissions=[],
        risk="low",
        executor=multiply,
        idempotent=True,
    ))
    registry.register(Capability(
        name="calculator.divide",
        description="Divide numbers",
        input_schema={"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}, "required": ["values"]},
        output_schema={"type": "number"},
        permissions=[],
        risk="low",
        executor=divide,
        idempotent=True,
    ))
    registry.register(Capability(
        name="calculator.power",
        description="Raise base to exponent",
        input_schema={"type": "object", "properties": {"base": {"type": "number"}, "exponent": {"type": "number"}}, "required": ["base", "exponent"]},
        output_schema={"type": "number"},
        permissions=[],
        risk="low",
        executor=power,
        idempotent=True,
    ))
    registry.register(Capability(
        name="calculator.evaluate",
        description="Evaluate a math expression",
        input_schema={"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]},
        output_schema={"type": "number"},
        permissions=[],
        risk="low",
        executor=evaluate,
        idempotent=True,
    ))