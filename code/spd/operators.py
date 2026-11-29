"""Edit operators for Security Protection Depth (SPD), Python.

An *edit* is one application of one operator at one site. Operators come in
two families:

  generic   - ordinary maintenance-style edits (delete a statement, force a
              condition, drop an operand, unwrap a call, drop/flip a keyword,
              relax a comparison, shrink a constant). They know nothing about
              security.
  security  - CWE-family weakenings that a generic edit cannot express in one
              step (weak-API swap, randomness to constant, query/command
              parameter inlining, verification off, permission widening).

Each operator only proposes candidates. Whether a candidate is
test-preserving or breaks security is decided by execution, never here.

Mutation sites are restricted to code inside function definitions; imports,
docstrings and decorators are never mutated.
"""
from __future__ import annotations

import ast
import copy
import hashlib
from dataclasses import dataclass, field
from typing import Callable, Iterator, List, Optional, Tuple

GENERIC = "generic"
SECURITY = "security"


@dataclass(frozen=True)
class Edit:
    op: str
    family: str
    lineno: int
    desc: str
    sig: Tuple[str, ...] = ()   # identifying API names / constants of the edited element


TRIVIAL_CONSTS = {"", "0", "1", "-1", "None", "True", "False", "r", "w", "rb", "wb", "utf-8"}


def signature(node: ast.AST) -> Tuple[str, ...]:
    """API/attribute names and non-trivial constants of a code element.
    Local variable names are excluded so the signature survives renaming."""
    if isinstance(node, (ast.If, ast.While)):
        node = node.test
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute):
            out.add(n.attr)
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
            out.add(n.func.id)
        elif isinstance(n, ast.Constant) and not isinstance(n.value, bytes):
            v = repr(n.value) if not isinstance(n.value, str) else n.value
            if str(v) not in TRIVIAL_CONSTS and len(str(v)) <= 60:
                out.add(str(v))
    return tuple(sorted(out))


def code_tokens(source: str) -> set:
    """Token set comparable with `signature` for a whole program."""
    try:
        return set(signature(ast.parse(source)))
    except SyntaxError:
        return set()


@dataclass
class Mutant:
    edit: Edit
    source: str
    key: str = field(default="")

    def __post_init__(self):
        if not self.key:
            self.key = source_key(self.source)


def source_key(source: str) -> str:
    """Hash of the normalised source (comments/formatting ignored)."""
    try:
        norm = ast.unparse(ast.parse(source))
    except SyntaxError:
        norm = source
    return hashlib.sha256(norm.encode()).hexdigest()[:20]


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ""


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_docstring(stmt: ast.stmt, parent: ast.AST, idx: int) -> bool:
    return (
        idx == 0
        and isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module))
        and isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _annotate(tree: ast.AST) -> None:
    """Set .parent / .in_func on every node."""
    tree.parent = None  # type: ignore[attr-defined]
    tree.in_func = False  # type: ignore[attr-defined]
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            child.parent = node  # type: ignore[attr-defined]
            child.in_func = node.in_func or isinstance(  # type: ignore[attr-defined]
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
            )


def _in_decorator_or_sig(node: ast.AST) -> bool:
    cur = node
    while getattr(cur, "parent", None) is not None:
        p = cur.parent  # type: ignore[attr-defined]
        if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if cur in p.decorator_list or cur is p.args or cur is p.returns:
                return True
            return False
        if isinstance(p, ast.arguments):
            return True
        cur = p
    return False


def _eligible(node: ast.AST) -> bool:
    return bool(getattr(node, "in_func", False)) and not _in_decorator_or_sig(node)


# A site is (node_index_in_walk_order, op_name, payload). Applying a site
# deep-copies the tree, finds the node with the same walk index, and
# transforms it. ast.walk order is deterministic for structurally equal trees.
Site = Tuple[int, str, object]


# --------------------------------------------------------------------------
# security tables
# --------------------------------------------------------------------------

WEAK_API = {
    # attribute / function name -> weaker replacement name
    "sha256": "md5", "sha384": "md5", "sha512": "md5", "sha224": "md5",
    "sha3_256": "md5", "sha3_512": "md5", "blake2b": "md5", "blake2s": "md5",
    "SHA256": "MD5", "SHA512": "MD5",
    "safe_load": "unsafe_load", "safe_load_all": "unsafe_load_all",
    "literal_eval": "eval",
    "MODE_GCM": "MODE_ECB", "MODE_CBC": "MODE_ECB", "MODE_CTR": "MODE_ECB",
    "MODE_EAX": "MODE_ECB",
    "SystemRandom": "Random",
    "realpath": "normpath",
    "NamedTemporaryFile": "_spd_mktemp_file",
    "mkstemp": "_spd_mkstemp_insecure",
}
WEAK_HASH_STR = {"sha256": "md5", "sha384": "md5", "sha512": "md5", "sha224": "md5",
                 "SHA256": "MD5", "SHA512": "MD5", "sha3_256": "md5"}
RANDOM_SOURCES = {"urandom", "get_random_bytes", "token_bytes", "randbytes",
                  "token_hex", "token_urlsafe", "getrandbits"}
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
PARAM_QUERY_FUNCS = {"execute", "executemany"}
XPATH_FUNCS = {"xpath", "XPath"}
PERM_FUNCS = {"chmod", "fchmod", "lchmod", "mkdir", "makedirs", "umask", "open"}
STR_METHODS = {"replace", "strip", "lstrip", "rstrip", "lower", "upper", "encode",
               "decode", "translate", "removeprefix", "removesuffix", "casefold"}
VERIFY_KW = {"verify", "check_hostname", "verify_signature", "verify_exp", "autoescape"}

# Helpers injected into a module when a security operator needs them. They
# implement the *insecure* variant generically (no escaping at all).
HELPERS = {
    "_spd_inline_sql": '''
def _spd_inline_sql(q, params=()):
    if isinstance(params, dict):
        for k, v in params.items():
            q = q.replace(':' + str(k), "'" + str(v) + "'").replace('%(' + str(k) + ')s', "'" + str(v) + "'")
        return q
    for v in (params if isinstance(params, (list, tuple)) else (params,)):
        rep = "'" + str(v) + "'"
        if '?' in q:
            q = q.replace('?', rep, 1)
        else:
            q = q.replace('%s', rep, 1)
    return q
''',
    "_spd_inline_xpath": '''
def _spd_inline_xpath(q, **kw):
    for k, v in sorted(kw.items(), key=lambda kv: -len(kv[0])):
        q = q.replace('$' + k, "'" + str(v) + "'")
    return q
''',
    "_spd_mktemp_file": '''
def _spd_mktemp_file(*a, mode='w+b', delete=True, **kw):
    import tempfile as _t
    return open(_t.mktemp(), mode)
''',
    "_spd_mkstemp_insecure": '''
def _spd_mkstemp_insecure(*a, **kw):
    import tempfile as _t, os as _o
    p = _t.mktemp()
    return _o.open(p, _o.O_RDWR | _o.O_CREAT, 0o666), p
''',
}


# --------------------------------------------------------------------------
# site enumeration
# --------------------------------------------------------------------------

def enumerate_sites(tree: ast.AST) -> List[Site]:
    _annotate(tree)
    sites: List[Site] = []
    for idx, node in enumerate(ast.walk(tree)):
        if not _eligible(node) and not isinstance(node, ast.stmt):
            continue

        # ---- statements --------------------------------------------------
        if isinstance(node, ast.stmt) and _eligible(node):
            parent = node.parent  # type: ignore[attr-defined]
            body_pos = None
            for fname in ("body", "orelse", "finalbody", "handlers"):
                lst = getattr(parent, fname, None)
                if isinstance(lst, list) and node in lst:
                    body_pos = lst.index(node)
                    break
            if (
                body_pos is not None
                and not isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef,
                                          ast.AsyncFunctionDef, ast.ClassDef, ast.Pass,
                                          ast.Global, ast.Nonlocal))
                and not _is_docstring(node, parent, body_pos)
            ):
                sites.append((idx, "STMT_DEL", None))
            if isinstance(node, ast.If):
                sites.append((idx, "COND_TRUE", None))
                sites.append((idx, "COND_FALSE", None))
            if isinstance(node, ast.While):
                sites.append((idx, "COND_FALSE", None))

        if not _eligible(node):
            continue

        # ---- expressions -------------------------------------------------
        if isinstance(node, ast.IfExp):
            sites.append((idx, "COND_TRUE", None))
            sites.append((idx, "COND_FALSE", None))
        if isinstance(node, ast.BoolOp) and len(node.values) >= 2:
            for i in range(len(node.values)):
                sites.append((idx, "BOOL_DROP", i))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            sites.append((idx, "NOT_DROP", None))
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
                sites.append((idx, "CMP_RELAX", None))
            if isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot)):
                sites.append((idx, "CMP_NEGATE", None))
        if isinstance(node, ast.Constant) and type(node.value) is int and node.value >= 8:
            parent = node.parent  # type: ignore[attr-defined]
            if not (isinstance(parent, ast.Call) and _call_name(parent) in PERM_FUNCS):
                sites.append((idx, "NUM_WEAKEN", None))

        if isinstance(node, ast.Call):
            name = _call_name(node)
            has_star = any(isinstance(a, ast.Starred) for a in node.args)
            # generic
            if node.args and not has_star:
                sites.append((idx, "UNWRAP_ARG", None))
            if isinstance(node.func, ast.Attribute):
                # x.m(...) -> x : receiver is a computed value (not a module path
                # like os.path), or m is a value-transforming str/bytes method.
                recv_is_path = _dotted(node.func.value) != ""
                if (not recv_is_path) or name in STR_METHODS:
                    sites.append((idx, "UNWRAP_RECV", None))
            for k, kw in enumerate(node.keywords):
                if kw.arg is None:
                    continue
                sites.append((idx, "KWARG_DROP", k))
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
                    sites.append((idx, "KWARG_FLIP", k))
            # security
            if name in RANDOM_SOURCES:
                sites.append((idx, "RAND_CONST", None))
            if name in PARAM_QUERY_FUNCS and len(node.args) >= 2:
                sites.append((idx, "PARAM_INLINE_SQL", None))
            if name in XPATH_FUNCS and node.keywords:
                sites.append((idx, "PARAM_INLINE_XPATH", None))
            if name in SUBPROCESS_FUNCS and node.args and isinstance(
                node.args[0], (ast.List, ast.Tuple, ast.Name)
            ):
                sites.append((idx, "SHELL_INLINE", None))
            if name == "compare_digest" and len(node.args) == 2:
                sites.append((idx, "DIGEST_TO_EQ", None))
            if _dotted(node.func).endswith("jwt.decode") or (name == "decode" and "jwt" in _dotted(node.func)):
                sites.append((idx, "VERIFY_OFF", None))
            for k, kw in enumerate(node.keywords):
                if kw.arg in VERIFY_KW and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    sites.append((idx, "VERIFY_OFF_KW", k))
            if name in PERM_FUNCS:
                for j, a in enumerate(node.args):
                    if isinstance(a, ast.Constant) and type(a.value) is int and a.value not in (0o777,):
                        sites.append((idx, "PERM_WIDEN", ("arg", j)))
                for k, kw in enumerate(node.keywords):
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and type(kw.value.value) is int:
                        sites.append((idx, "PERM_WIDEN", ("kw", k)))
        if isinstance(node, ast.Attribute) and node.attr in WEAK_API:
            sites.append((idx, "WEAK_API", node.attr))
        if isinstance(node, ast.Name) and node.id in WEAK_API and isinstance(node.ctx, ast.Load):
            sites.append((idx, "WEAK_API", node.id))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in WEAK_HASH_STR:
            sites.append((idx, "WEAK_HASH_STR", node.value))
    return sites


FAMILY = {
    "STMT_DEL": GENERIC, "COND_TRUE": GENERIC, "COND_FALSE": GENERIC,
    "BOOL_DROP": GENERIC, "NOT_DROP": GENERIC, "CMP_RELAX": GENERIC,
    "CMP_NEGATE": GENERIC, "NUM_WEAKEN": GENERIC, "UNWRAP_ARG": GENERIC,
    "UNWRAP_RECV": GENERIC, "KWARG_DROP": GENERIC, "KWARG_FLIP": GENERIC,
    "RAND_CONST": SECURITY, "PARAM_INLINE_SQL": SECURITY,
    "PARAM_INLINE_XPATH": SECURITY, "SHELL_INLINE": SECURITY,
    "DIGEST_TO_EQ": SECURITY, "VERIFY_OFF": SECURITY, "VERIFY_OFF_KW": SECURITY,
    "PERM_WIDEN": SECURITY, "WEAK_API": SECURITY, "WEAK_HASH_STR": SECURITY,
}
ALL_OPS = tuple(FAMILY)
GENERIC_OPS = tuple(o for o, f in FAMILY.items() if f == GENERIC)


# --------------------------------------------------------------------------
# application
# --------------------------------------------------------------------------

_RELAX = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt}
_NEG = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In,
        ast.Is: ast.IsNot, ast.IsNot: ast.Is}


def _replace_child(parent: ast.AST, old: ast.AST, new: Optional[ast.AST]) -> None:
    for fname, value in ast.iter_fields(parent):
        if isinstance(value, list):
            for i, v in enumerate(value):
                if v is old:
                    if new is None:
                        del value[i]
                    else:
                        value[i] = new
                    return
        elif value is old:
            setattr(parent, fname, new)
            return
    raise ValueError("child not found")


def _apply(tree: ast.Module, site: Site) -> Tuple[ast.Module, str, set]:
    """Return (new_tree, description, helpers_needed)."""
    idx, op, payload = site
    t = copy.deepcopy(tree)
    _annotate(t)
    node = None
    for i, n in enumerate(ast.walk(t)):
        if i == idx:
            node = n
            break
    assert node is not None
    parent = node.parent  # type: ignore[attr-defined]
    helpers: set = set()
    src = ast.unparse(node) if not isinstance(node, ast.stmt) else ast.unparse(node).splitlines()[0]
    src = src[:70]

    if op == "STMT_DEL":
        _replace_child(parent, node, ast.Pass())
        desc = f"delete `{src}`"
    elif op in ("COND_TRUE", "COND_FALSE"):
        node.test = ast.Constant(op == "COND_TRUE")
        desc = f"force condition {op == 'COND_TRUE'} in `{src}`"
    elif op == "BOOL_DROP":
        vals = [v for j, v in enumerate(node.values) if j != payload]
        new = vals[0] if len(vals) == 1 else ast.BoolOp(op=node.op, values=vals)
        _replace_child(parent, node, new)
        desc = f"drop operand {payload} of `{src}`"
    elif op == "NOT_DROP":
        _replace_child(parent, node, node.operand)
        desc = f"drop `not` in `{src}`"
    elif op == "CMP_RELAX":
        node.ops = [_RELAX[type(node.ops[0])]()]
        desc = f"shift boundary in `{src}`"
    elif op == "CMP_NEGATE":
        node.ops = [_NEG[type(node.ops[0])]()]
        desc = f"negate comparison `{src}`"
    elif op == "NUM_WEAKEN":
        node.value = node.value // 2
        desc = f"halve constant `{src}`"
    elif op == "UNWRAP_ARG":
        _replace_child(parent, node, node.args[0])
        desc = f"unwrap call `{src}` -> first argument"
    elif op == "UNWRAP_RECV":
        _replace_child(parent, node, node.func.value)
        desc = f"unwrap method `{src}` -> receiver"
    elif op == "KWARG_DROP":
        kw = node.keywords.pop(payload)
        desc = f"drop keyword `{kw.arg}` in `{src}`"
    elif op == "KWARG_FLIP":
        kw = node.keywords[payload]
        kw.value = ast.Constant(not kw.value.value)
        desc = f"flip keyword `{kw.arg}` in `{src}`"
    elif op == "RAND_CONST":
        name = _call_name(node)
        n = node.args[0] if node.args else ast.Constant(16)
        if name in ("token_hex",):
            new = ast.BinOp(ast.Constant("00"), ast.Mult(), n)
        elif name in ("token_urlsafe",):
            new = ast.BinOp(ast.Constant("A"), ast.Mult(), n)
        elif name == "getrandbits":
            new = ast.Constant(0)
        else:
            new = ast.BinOp(ast.Constant(b"\x00"), ast.Mult(), n)
        _replace_child(parent, node, new)
        desc = f"replace randomness `{src}` with a constant"
    elif op == "PARAM_INLINE_SQL":
        q, params = node.args[0], node.args[1]
        node.args = [ast.Call(ast.Name("_spd_inline_sql", ast.Load()), [q, params], [])] + node.args[2:]
        helpers.add("_spd_inline_sql")
        desc = f"inline query parameters into the string in `{src}`"
    elif op == "PARAM_INLINE_XPATH":
        q = node.args[0] if node.args else ast.Constant("")
        call = ast.Call(ast.Name("_spd_inline_xpath", ast.Load()), [q], node.keywords)
        node.args = [call] + node.args[1:]
        node.keywords = []
        helpers.add("_spd_inline_xpath")
        desc = f"inline XPath variables into the query in `{src}`"
    elif op == "SHELL_INLINE":
        a0 = node.args[0]
        joined = ast.Call(
            ast.Attribute(ast.Constant(" "), "join", ast.Load()),
            [ast.Call(ast.Name("map", ast.Load()), [ast.Name("str", ast.Load()), a0], [])],
            [],
        )
        node.args[0] = joined
        node.keywords = [k for k in node.keywords if k.arg != "shell"] + [
            ast.keyword("shell", ast.Constant(True))
        ]
        desc = f"build shell string and set shell=True in `{src}`"
    elif op == "DIGEST_TO_EQ":
        new = ast.Compare(node.args[0], [ast.Eq()], [node.args[1]])
        _replace_child(parent, node, new)
        desc = f"constant-time compare -> `==` in `{src}`"
    elif op == "VERIFY_OFF":
        node.keywords = [k for k in node.keywords if k.arg != "options"] + [
            ast.keyword("options", ast.Dict([ast.Constant("verify_signature")], [ast.Constant(False)]))
        ]
        desc = f"disable signature verification in `{src}`"
    elif op == "VERIFY_OFF_KW":
        kw = node.keywords[payload]
        kw.value = ast.Constant(False)
        desc = f"turn off `{kw.arg}` in `{src}`"
    elif op == "PERM_WIDEN":
        kind, j = payload
        if kind == "arg":
            node.args[j] = ast.Constant(0 if _call_name(node) == "umask" else 0o777)
        else:
            node.keywords[j].value = ast.Constant(0o777)
        desc = f"widen permissions in `{src}`"
    elif op == "WEAK_API":
        new_name = WEAK_API[payload]
        if isinstance(node, ast.Attribute):
            if new_name.startswith("_spd_"):
                _replace_child(parent, node, ast.Name(new_name, ast.Load()))
                helpers.add(new_name)
            else:
                node.attr = new_name
        else:
            node.id = new_name
            if new_name.startswith("_spd_"):
                helpers.add(new_name)
        desc = f"swap `{payload}` -> `{new_name}`"
    elif op == "WEAK_HASH_STR":
        node.value = WEAK_HASH_STR[payload]
        desc = f"swap hash name '{payload}' -> '{node.value}'"
    else:  # pragma: no cover
        raise ValueError(op)
    ast.fix_missing_locations(t)
    return t, desc, helpers


def _inject_helpers(source: str, helpers: set) -> str:
    if not helpers:
        return source
    missing = [h for h in sorted(helpers) if f"def {h}(" not in source]
    if not missing:
        return source
    return source.rstrip() + "\n\n" + "\n".join(HELPERS[h].strip() + "\n" for h in missing)


def mutants(source: str, ops: Optional[Tuple[str, ...]] = None) -> Iterator[Mutant]:
    """All distinct one-edit mutants of `source` (deduplicated, no-ops removed)."""
    ops = ops or ALL_OPS
    tree = ast.parse(source)
    base_key = source_key(source)
    seen = {base_key}
    for site in enumerate_sites(tree):
        if site[1] not in ops:
            continue
        try:
            new_tree, desc, helpers = _apply(tree, site)
            new_src = _inject_helpers(ast.unparse(new_tree), helpers)
        except Exception:
            continue
        key = source_key(new_src)
        if key in seen:
            continue
        seen.add(key)
        lineno, sig = 0, ()
        for i, n in enumerate(ast.walk(tree)):
            if i == site[0]:
                lineno = getattr(n, "lineno", 0)
                sig = signature(n)
                break
        yield Mutant(Edit(site[1], FAMILY[site[1]], lineno, desc, sig), new_src, key)
