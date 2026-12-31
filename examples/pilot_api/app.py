"""Mini API HTTP standard-library (projet pilote CERBÈRE, zéro dépendance externe)."""

from __future__ import annotations

import ast
import json
import operator
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}


def safe_calc(expr: str) -> float:
    """Évalue une expression arithmétique simple sans eval()."""
    tree = ast.parse(expr, mode="eval")

    def _eval(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](_eval(node.left), _eval(node.right))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -_eval(node.operand)
        raise ValueError("Expression non autorisée")

    return _eval(tree)


def get_api_token() -> str:
    """Lit le jeton d'API depuis l'environnement (jamais codé en dur)."""
    return os.environ.get("PILOT_API_TOKEN", "")


def handle_get(path: str) -> tuple[int, dict[str, Any]]:
    parsed = urlparse(path)
    if parsed.path == "/health":
        return 200, {"status": "ok", "service": "pilot-api"}
    if parsed.path == "/calc":
        raw = parse_qs(parsed.query).get("expr", [""])[0]
        try:
            return 200, {"expr": raw, "result": safe_calc(raw)}
        except (ValueError, SyntaxError, ZeroDivisionError) as exc:
            return 400, {"error": str(exc)}
    return 404, {"error": "not found"}


class PilotHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        code, payload = handle_get(self.path)
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(host: str = "127.0.0.1", port: int = 8080) -> None:
    HTTPServer((host, port), PilotHandler).serve_forever()


if __name__ == "__main__":
    serve()
