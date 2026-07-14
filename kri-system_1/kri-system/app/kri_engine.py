"""Motor de cálculo de KRIs.

Evalúa las fórmulas declaradas en config/kris.yaml sobre un conjunto de
métricas y clasifica el resultado en un nivel de riesgo.

La evaluación es *restringida*: solo se permiten operaciones aritméticas y los
nombres de métricas provistos. No se expone ningún builtin ni acceso a atributos,
por lo que una fórmula del catálogo no puede ejecutar código arbitrario.
"""
from __future__ import annotations

import ast
import operator
from dataclasses import dataclass

from app.config import KRIDefinition

# Operadores permitidos en las fórmulas.
_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.FloorDiv: operator.floordiv,
}
_UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}


class FormulaError(ValueError):
    """La fórmula es inválida o faltan métricas para evaluarla."""


def _eval_node(node: ast.AST, variables: dict[str, float]) -> float:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, variables)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)):
            return float(node.value)
        raise FormulaError(f"Constante no permitida: {node.value!r}")
    if isinstance(node, ast.Name):
        if node.id not in variables:
            raise FormulaError(f"Métrica faltante: '{node.id}'")
        return float(variables[node.id])
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
        left = _eval_node(node.left, variables)
        right = _eval_node(node.right, variables)
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and right == 0:
            return 0.0  # evita división por cero -> se trata como 0
        return _BIN_OPS[type(node.op)](left, right)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return _UNARY_OPS[type(node.op)](_eval_node(node.operand, variables))
    raise FormulaError(f"Expresión no permitida: {ast.dump(node)}")


def evaluate_formula(formula: str, metrics: dict[str, float]) -> float:
    try:
        tree = ast.parse(formula, mode="eval")
    except SyntaxError as exc:  # pragma: no cover - config error
        raise FormulaError(f"Fórmula inválida '{formula}': {exc}") from exc
    return float(_eval_node(tree, metrics))


@dataclass
class KRIResult:
    definition: KRIDefinition
    value: float
    level: str
    is_critical: bool


def compute_kri(definition: KRIDefinition, metrics: dict[str, float]) -> KRIResult:
    """Calcula el valor de un KRI y su nivel de riesgo a partir de las métricas."""
    value = round(evaluate_formula(definition.formula, metrics), 4)
    return KRIResult(
        definition=definition,
        value=value,
        level=definition.classify(value),
        is_critical=definition.is_critical(value),
    )
