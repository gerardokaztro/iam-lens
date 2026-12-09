"""Lectura y normalización de las fuentes de patrones de escalación (pathfinding.cloud, cloud-audit, Pacu).

Usado por scripts/build-data.py. Solo lectura de las fuentes; no escribe nada.
Requiere PyYAML para pathfinding.cloud (pip install pyyaml). Compatible con Python 3.9+.
"""
import ast
import json
import re
from pathlib import Path

SVC_RE = re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.amazonaws\.com)\b")

SRC_PF, SRC_CA, SRC_PACU = "pf", "ca", "pacu"


def perm_set(perms):
    """Conjunto de permisos en minúscula (comparación sin distinguir mayúsculas, como IAM)."""
    return frozenset(p.strip().lower() for p in perms)


def read_pathfinding(repo_dir):
    """Paths AWS de pathfinding.cloud: data/paths/aws/**/*.yaml."""
    import yaml  # dependencia de desarrollo, no del sitio
    entries = []
    for f in sorted(Path(repo_dir).glob("data/paths/aws/**/*.yaml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        req = [p["permission"] for p in d["permissions"]["required"]]
        fd = (d.get("discoveryAttribution") or {}).get("firstDocumented") or {}
        entries.append({
            "src": SRC_PF, "id": d["id"], "ref": "%s:%s" % (SRC_PF, d["id"]),
            "name": d["name"], "req": perm_set(req), "req_display": req,
            "category": d["category"], "services": d.get("services", []),
            "origin": {"author": fd.get("author"), "org": fd.get("organization") or fd.get("source"), "date": fd.get("date")},
            # Servicio en el que debe confiar el rol que se pasa (p. ej. "lambda.amazonaws.com"), según los prerrequisitos.
            "svc": sorted(set(SVC_RE.findall(json.dumps(d.get("prerequisites") or {})))),
        })
    return entries


def _literal_methods_dict(node):
    """Evalúa un dict literal de _MethodDef(...) sin ejecutar el código de cloud-audit."""
    out = {}
    for k, v in zip(node.keys, node.values):
        kw = {a.arg: a.value for a in v.keywords}
        out[k.value] = {
            "actions": [e.value for e in kw["actions"].elts],
            "category": kw["category"].attr,
            "severity": kw["severity"].attr,
            "target": kw["target"].value,
        }
    return out


def read_cloud_audit(repo_dir):
    """ESCALATION_METHODS de cloud-audit (60 métodos action-based; los AssumeRole:* son análisis de grafo)."""
    path = Path(repo_dir) / "src/cloud_audit/providers/aws/iam_analyzer.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    methods = None
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "ESCALATION_METHODS":
            methods = _literal_methods_dict(node.value)
    if not methods:
        raise SystemExit("No se encontró ESCALATION_METHODS en %s" % path)
    entries = []
    for name, m in methods.items():
        entries.append({
            "src": SRC_CA, "id": name, "ref": "%s:%s" % (SRC_CA, name), "name": name,
            "req": perm_set(m["actions"]), "req_display": m["actions"],
            "category": m["category"].lower(), "severity": m["severity"], "target": m["target"],
        })
    return entries


def read_pacu(repo_dir):
    """Métodos de iam__privesc_scan. True = permiso requerido; False = solo enumeración (se ignora)."""
    path = Path(repo_dir) / "pacu/modules/iam__privesc_scan/main.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    tables = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ("user_escalation_methods", "role_escalation_methods"):
                tables[node.targets[0].id] = ast.literal_eval(node.value)
    if len(tables) != 2:
        raise SystemExit("No se encontraron las tablas de métodos de Pacu en %s" % path)
    entries = []
    for table, ctx in (("user_escalation_methods", "user"), ("role_escalation_methods", "role")):
        for name, perms in tables[table].items():
            req = [p for p, required in perms.items() if required is True]
            entries.append({
                "src": SRC_PACU, "id": name, "ref": "%s:%s" % (SRC_PACU, name), "name": name,
                "req": perm_set(req), "req_display": req, "ctx": ctx,
            })
    return entries


def group_by_set(entries):
    """Agrupa entradas con el MISMO conjunto exacto de permisos requeridos."""
    groups = {}
    for e in entries:
        groups.setdefault(e["req"], []).append(e)
    return groups


def read_cloud_audit_lateral(repo_dir):
    """Nombres de LATERAL_METHODS (categoría 9 de cloud-audit): análisis de grafo de trust de toda la cuenta."""
    path = Path(repo_dir) / "src/cloud_audit/providers/aws/iam_trust_graph.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "LATERAL_METHODS":
            return [k.value for k in node.value.keys]
    raise SystemExit("No se encontró LATERAL_METHODS en %s" % path)


def read_cloud_audit_lateral_defs(repo_dir):
    """LATERAL_METHODS de cloud-audit con su severidad base y descripción, sin ejecutar su código."""
    path = Path(repo_dir) / "src/cloud_audit/providers/aws/iam_trust_graph.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "LATERAL_METHODS":
            out = []
            for k, v in zip(node.value.keys, node.value.values):
                kw = {a.arg: a.value for a in v.keywords}
                out.append({"id": k.value, "base_severity": kw["base_severity"].attr, "description": kw["description"].value})
            return out
    raise SystemExit("No se encontró LATERAL_METHODS en %s" % path)
