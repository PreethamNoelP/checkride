"""Tool entry points and agent reachability, across the whole scan.

A sensitive call is only an agent risk if the model can reach it. This
module finds the functions the model can call directly (tool entry points)
and everything those functions call, transitively and across files, so the
rules can judge exactly that code.

Entry points are recognized by:

  - a decorator naming a tool: @mcp.tool(), @tool, @server.call_tool(),
    @function_tool, @agent.tool_plain, @kernel_function,
    @register_for_llm(), plus `extra_tool_decorators` from config;
  - registration by reference: mcp.add_tool(fn), Tool(func=fn),
    FunctionTool.from_defaults(fn=fn), StructuredTool.from_function(fn),
    register_function(fn, ...), any call with `tools=[...]`/`functions=[...]`,
    and module-level `TOOLS = [...]`/`tool_map = {...}` tables;
  - class-based tools: run/_run/_arun/invoke/forward/... on a class whose
    base names a tool (BaseTool, Tool);
  - `extra_tool_entry_points` from config (dotted or bare names).

Calls are resolved statically: local names, `self.method`, module
attributes through imports (including relative imports), constructors,
functions passed as callbacks, methods of objects whose class is known
(`OPS = Ops()`, `self.store = Store()`, an imported object; inherited
methods across files), `getattr(self, f"_do_{x}")()` and local dispatch
tables. A method call on an unknown receiver links to
every same-named function in the same file -- an over-approximation, which
errs toward judging more code, never less.

Each analysis also records whether every path into a helper is gated by an
approval check (see approval.py), so `def _rm(p): shutil.rmtree(p)` called
only from behind `if not request_approval(...): return` is not reported.
"""

import ast
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from checkride.astutils import FunctionNode, dotted_name, word_tokens

if TYPE_CHECKING:
    from checkride.astutils import FileContext

Key = tuple[str, int, int]  # (file path as reported, def lineno, def col)

TOOL_DECORATOR_NAMES = frozenset({
    "kernel_function", "register_for_llm", "register_for_execution",
    "function_tool", "ai_function", "llm_tool",
})
REGISTER_CALL_NAMES = frozenset({
    "add_tool", "register_tool", "register_function", "from_function",
    "register_for_llm", "register_for_execution",
})
TOOL_KWARGS = frozenset({"tools", "functions", "function_map", "tool_map"})
FUNC_KWARGS = frozenset({"fn", "func", "function", "coroutine", "handler", "callable"})
TOOL_CLASS_METHODS = frozenset({
    "_run", "_arun", "run", "arun", "invoke", "ainvoke", "__call__",
    "call", "acall", "execute", "forward",
})


def key_of(path: str, fn: FunctionNode) -> Key:
    return (path, fn.lineno, fn.col_offset)


def is_tool_decorator(
    dec: ast.expr, aliases: dict[str, str], extra: frozenset[str] = frozenset()
) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    name = dotted_name(target, aliases)
    if name is None:
        return False
    last = name.rsplit(".", 1)[-1]
    return (
        "tool" in word_tokens(name)
        or last in TOOL_DECORATOR_NAMES
        or name in extra
        or last in extra
    )


# -- per-file summary -------------------------------------------------------

Ref = tuple[str, str, str]
# ("name", id, "")          bare call foo()
# ("method", class, attr)   self.attr() inside class
# ("dotted", dotted, "")    module-qualified call, alias-resolved
# ("attr", "", attr)        attr() on an unknown receiver
# ("on", "kind:value", attr) attr() on an object whose class is the Ref
#                           (kind, value, ""): `OPS = Ops()` then `OPS.wipe()`
# ("prefix", class, prefix) a method of `class` picked at run time,
#                           `getattr(self, f"_do_{action}")()`; "" is any


@dataclass
class Edge:
    ref: Ref
    site: tuple[int, int]  # (lineno, col_offset) of the call
    gated: bool         # dominated by approval, caller params allowed
    gated_strict: bool  # dominated by approval, caller params excluded
    handled: bool = False  # inside a try body whose handler deals with failure
    # Argument slot (position or keyword) -> the caller's parameters the
    # value passed there is built from.
    args: tuple[tuple[int | str, frozenset[str]], ...] = ()


@dataclass
class FuncInfo:
    key: Key
    name: str
    qualname: str
    class_name: str | None
    parent: Key | None
    entry: bool
    approval_decorated: bool
    has_sink: bool
    logs: bool
    rate: bool
    edges: list[Edge] = field(default_factory=list)
    # The function is a decorator whose wrapper asks for approval before
    # calling the function it wraps (see _is_approval_decorator).
    approval_decorator: bool = False
    decorator_refs: list[Ref] = field(default_factory=list)
    params: tuple[str, ...] = ()  # positional parameters, in order
    model_params: frozenset[str] = frozenset()  # parameters a caller can choose


@dataclass
class FileSummary:
    path: str
    module: str
    functions: dict[Key, FuncInfo]
    toplevel: dict[str, Key]
    classes: dict[str, dict[str, Key]]
    nested: dict[Key, dict[str, Key]]
    aliases: dict[str, str]
    registrations: list[Ref]
    class_bases: dict[str, list[Ref]] = field(default_factory=dict)
    # Module-level `NAME = Class(...)`: the class each object was built from.
    instances: dict[str, Ref] = field(default_factory=dict)


def _module_aliases(
    nodes: Iterable[ast.AST], module: str, is_package: bool
) -> dict[str, str]:
    """Import aliases including relative imports, resolved against `module`."""
    package = module if is_package else module.rpartition(".")[0]
    aliases: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname is not None:
                    aliases[alias.asname] = alias.name
                else:
                    # `import ops` binds ops; `import a.b` binds a.
                    root = alias.name.split(".", 1)[0]
                    aliases.setdefault(root, root)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base_parts = package.split(".") if package else []
                if node.level > 1:
                    base_parts = base_parts[: len(base_parts) - (node.level - 1)]
                base = ".".join(base_parts)
                source = ".".join(p for p in (base, node.module or "") if p)
            else:
                source = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{source}.{alias.name}" if source else alias.name
    return aliases


def _ref_for(func: ast.expr, aliases: dict[str, str], class_name: str | None) -> Ref | None:
    if isinstance(func, ast.Name):
        if func.id in aliases:
            return ("dotted", aliases[func.id], "")
        return ("name", func.id, "")
    if isinstance(func, ast.Attribute):
        root: ast.expr = func
        while isinstance(root, ast.Attribute):
            root = root.value
        if (
            isinstance(root, ast.Name)
            and root.id in ("self", "cls")
            and func.value is root
            and class_name is not None
        ):
            return ("method", class_name, func.attr)
        if isinstance(root, ast.Name) and root.id in aliases:
            dotted = dotted_name(func, aliases)
            if dotted is not None:
                return ("dotted", dotted, "")
        if isinstance(root, ast.Name) and func.value is root:
            return ("method", root.id, func.attr)  # Class.method or obj.method
        return ("attr", "", func.attr)
    return None


def _value_refs(node: ast.expr, aliases: dict[str, str], class_name: str | None) -> list[Ref]:
    """Function references inside a value: a name, an attribute, or the
    elements of a list/tuple/set/dict of them."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [r for e in node.elts for r in _value_refs(e, aliases, class_name)]
    if isinstance(node, ast.Dict):
        return [r for v in node.values for r in _value_refs(v, aliases, class_name)]
    if isinstance(node, ast.Call):
        # Tool(func=f) inside a list: recurse into its arguments.
        return [
            r
            for a in [*node.args, *(kw.value for kw in node.keywords)]
            for r in _value_refs(a, aliases, class_name)
        ]
    if isinstance(node, (ast.Name, ast.Attribute)):
        ref = _ref_for(node, aliases, class_name)
        return [ref] if ref is not None else []
    return []


def _scope_values(
    nodes: Iterable[ast.AST], aliases: dict[str, str], class_name: str | None
) -> tuple[dict[str, list[Ref]], dict[str, Ref]]:
    """One walk over a scope's assignments for two facts:

    - dispatch tables of function references (`HANDLERS = {"rm": do_rm}`):
      `HANDLERS[name](p)` and `HANDLERS.get(name)(p)` may run any of them;
    - `x = Something(...)`: what each name was built by, for names bound
      only that way. Whether `Something` is a class is settled at resolution.
    """
    tables: dict[str, list[Ref]] = {}
    types: dict[str, Ref] = {}
    other: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
            # `with Ops() as o:` -- assumed to enter as itself, as most do.
            name = node.optional_vars.id
            ref = _built_by(node.context_expr, aliases, class_name)
            if ref is not None and types.get(name, ref) == ref:
                types[name] = ref
            else:
                other.add(name)
            continue
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        if (
            isinstance(node, ast.Assign)
            and len(targets) == 1
            and isinstance(targets[0], ast.Name)
            and isinstance(value, (ast.Dict, ast.List, ast.Tuple, ast.Set))
        ):
            members = _value_refs(value, aliases, class_name)
            if members:
                tables.setdefault(targets[0].id, []).extend(members)
        ref = (
            _ref_for(value.func, aliases, class_name)
            if isinstance(value, ast.Call) and isinstance(value.func, (ast.Name, ast.Attribute))
            else None
        )
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            if ref is not None and types.get(target.id, ref) == ref:
                types[target.id] = ref
            else:
                other.add(target.id)
    return tables, {name: ref for name, ref in types.items() if name not in other}


def _built_by(value: ast.expr | None, aliases: dict[str, str], class_name: str | None) -> Ref | None:
    """What `Something(...)` names as the builder of the value it returns."""
    if isinstance(value, ast.Call) and isinstance(value.func, (ast.Name, ast.Attribute)):
        return _ref_for(value.func, aliases, class_name)
    return None


def _annotation_ref(annotation: ast.expr | None, aliases: dict[str, str]) -> Ref | None:
    """The class an annotation names: `Ops`, `mod.Ops`, `Optional[Ops]`,
    `Ops | None`."""
    if isinstance(annotation, ast.Subscript):
        inner = annotation.slice
        annotation = inner.elts[0] if isinstance(inner, ast.Tuple) and inner.elts else inner
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        annotation = annotation.left
    if isinstance(annotation, (ast.Name, ast.Attribute)):
        return _ref_for(annotation, aliases, None)
    return None


def _param_types(fn: FunctionNode, aliases: dict[str, str]) -> dict[str, Ref]:
    """Parameters annotated with a class (`ops: Ops`)."""
    a = fn.args
    return {
        x.arg: ref for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]
        if (ref := _annotation_ref(x.annotation, aliases)) is not None
    }


def _self_attr_types(cls: ast.ClassDef, ctx: "FileContext", aliases: dict[str, str]) -> dict[str, Ref]:
    """What each `self.x` holds: `self.x = Something(...)` or `self.x: T`
    in any method, `self.x = x` from a parameter annotated `x: T`, or a
    class attribute `x = Something(...)`. Names bound more than one way are
    left out."""
    types: dict[str, Ref] = {}
    other: set[str] = set()

    def bind(name: str, ref: Ref | None) -> None:
        if ref is not None and types.get(name, ref) == ref:
            types[name] = ref
        else:
            other.add(name)

    for stmt in cls.body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    bind(target.id, _built_by(stmt.value, aliases, cls.name))
    for fn in ctx.direct_defs(cls):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        params = _param_types(fn, aliases)
        for node in ctx.scope_nodes(fn):
            value: ast.expr | None
            annotation: ast.expr | None
            if isinstance(node, ast.Assign):
                targets, value, annotation = node.targets, node.value, None
            elif isinstance(node, ast.AnnAssign):
                targets, value, annotation = [node.target], node.value, node.annotation
            else:
                continue
            ref = _built_by(value, aliases, cls.name) or _annotation_ref(annotation, aliases)
            if ref is None and isinstance(value, ast.Name):
                ref = params.get(value.id)
            for target in targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == "self"
                ):
                    bind(target.attr, ref)
    return {name: ref for name, ref in types.items() if name not in other}


def _dynamic_method_prefix(func: ast.expr, class_name: str | None) -> str | None:
    """For `getattr(self, <computed>)(...)` inside a class, the constant
    start of the computed name (`f"_do_{action}"` -> "_do_", else "")."""
    if not (
        class_name is not None
        and isinstance(func, ast.Call)
        and isinstance(func.func, ast.Name)
        and func.func.id == "getattr"
        and len(func.args) >= 2
        and isinstance(func.args[0], ast.Name)
        and func.args[0].id in ("self", "cls")
        and not isinstance(func.args[1], ast.Constant)
    ):
        return None
    name = func.args[1]
    if (
        isinstance(name, ast.JoinedStr)
        and name.values
        and isinstance(name.values[0], ast.Constant)
        and isinstance(name.values[0].value, str)
    ):
        return name.values[0].value
    return ""


def _called_table(func: ast.expr) -> str | None:
    """`T` for a call through `T[key](...)` or `T.get(key)(...)`."""
    if isinstance(func, ast.Subscript) and isinstance(func.value, ast.Name):
        return func.value.id
    if (
        isinstance(func, ast.Call)
        and isinstance(func.func, ast.Attribute)
        and func.func.attr == "get"
        and isinstance(func.func.value, ast.Name)
    ):
        return func.func.value.id
    return None


def _registration_refs(
    call: ast.Call, aliases: dict[str, str], decorators: frozenset[str] = frozenset()
) -> list[Ref]:
    refs: list[Ref] = []
    # `mcp.tool()(fn)`, `mcp.tool(name="x")(fn)`: a tool decorator applied
    # by hand.
    if isinstance(call.func, ast.Call) and is_tool_decorator(call.func, aliases, decorators):
        for arg in call.args:
            if isinstance(arg, (ast.Name, ast.Attribute)):
                refs.extend(_value_refs(arg, aliases, None))
    name = dotted_name(call.func, aliases)
    if name is not None:
        tokens = word_tokens(name)
        last = name.rsplit(".", 1)[-1]
        if tokens & {"tool", "tools"} or last in REGISTER_CALL_NAMES:
            for arg in call.args:
                if isinstance(arg, (ast.Name, ast.Attribute)):
                    refs.extend(_value_refs(arg, aliases, None))
            for kw in call.keywords:
                if kw.arg in FUNC_KWARGS:
                    refs.extend(_value_refs(kw.value, aliases, None))
    for kw in call.keywords:
        if kw.arg in TOOL_KWARGS:
            refs.extend(_value_refs(kw.value, aliases, None))
    return refs


def summarize(ctx: "FileContext", module: str, is_package: bool = False) -> FileSummary:
    """Everything the cross-file analysis needs from one file. Holds no AST
    nodes, so a whole repository's summaries stay small."""
    from checkride.approval import _function_params
    from checkride.rules.audit import makes_log_call
    from checkride.rules.errorhandling import protection
    from checkride.rules.ratelimit import mentions_rate_limit

    tree = ctx.tree
    aliases = _module_aliases(ctx.all_nodes, module, is_package)
    config = ctx.config
    decorators = config.tool_decorators
    analyzer = ctx.approval
    sink_scopes = {
        id(ctx.enclosing_scope(call)) for call, _label in ctx.candidate_sensitive_calls
    }

    tables, module_types = _scope_values(ctx.scope_nodes(tree), aliases, None)
    self_types: dict[str, dict[str, Ref]] = {}
    class_bases: dict[str, list[Ref]] = {}

    functions: dict[Key, FuncInfo] = {}
    toplevel: dict[str, Key] = {}
    classes: dict[str, dict[str, Key]] = {}
    nested: dict[Key, dict[str, Key]] = {}
    registrations: list[Ref] = []

    def visit(body: Iterable[ast.stmt], prefix: str, class_name: str | None,
              tool_class: bool, parent: Key | None) -> None:
        for stmt in body:
            if isinstance(stmt, ast.ClassDef):
                bases = [dotted_name(b, aliases) or "" for b in stmt.bases]
                is_tool_class = any("tool" in word_tokens(b) for b in bases)
                classes.setdefault(stmt.name, {})
                class_bases[stmt.name] = [
                    ref for b in stmt.bases
                    if (ref := _ref_for(b, aliases, None)) is not None
                ]
                self_types[stmt.name] = _self_attr_types(stmt, ctx, aliases)
                visit(
                    ctx.direct_defs(stmt), f"{prefix}{stmt.name}.", stmt.name,
                    is_tool_class, parent,
                )
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                key = key_of(ctx.path, stmt)
                entry = not _is_stub(stmt, aliases) and (
                    any(is_tool_decorator(d, aliases, decorators) for d in stmt.decorator_list)
                    or (tool_class and stmt.name in TOOL_CLASS_METHODS)
                )
                info = FuncInfo(
                    key=key,
                    name=stmt.name,
                    qualname=f"{prefix}{stmt.name}",
                    class_name=class_name,
                    parent=parent,
                    entry=entry,
                    approval_decorated=analyzer.decorated(stmt),
                    has_sink=id(stmt) in sink_scopes,
                    logs=makes_log_call(stmt, config, aliases, ctx.scope_nodes(stmt)),
                    rate=mentions_rate_limit(stmt, config, ctx.scope_nodes(stmt)),
                    approval_decorator=_is_approval_decorator(stmt, ctx),
                    decorator_refs=[
                        ref for dec in stmt.decorator_list
                        if (ref := _ref_for(
                            dec.func if isinstance(dec, ast.Call) else dec,
                            aliases, class_name,
                        )) is not None
                    ],
                    params=tuple(
                        x.arg for x in [*stmt.args.posonlyargs, *stmt.args.args]
                    ),
                    model_params=_function_params(stmt),
                )
                sources = analyzer.param_sources(stmt)

                def arg_slots(
                    call: ast.Call, sources: dict[str, frozenset[str]] = sources
                ) -> tuple[tuple[int | str, frozenset[str]], ...]:
                    """Which of this function's parameters each argument of
                    `call` is built from (positional slots stop at `*args`)."""
                    pairs: list[tuple[int | str, ast.expr]] = []
                    for i, arg in enumerate(call.args):
                        if isinstance(arg, ast.Starred):
                            break
                        pairs.append((i, arg))
                    for kw in call.keywords:
                        if kw.arg is not None:
                            pairs.append((kw.arg, kw.value))
                    out = []
                    for slot, value in pairs:
                        read, _config, asks = analyzer._sources(value, set(sources))
                        found = frozenset().union(*(sources[r] for r in read if r in sources))
                        if found and not asks:
                            out.append((slot, found))
                    return tuple(out)

                functions[key] = info
                if parent is not None:
                    nested.setdefault(parent, {})[stmt.name] = key
                elif class_name is not None:
                    classes[class_name][stmt.name] = key
                else:
                    toplevel[stmt.name] = key
                # `f = do_rm` ... `f(p)`: a local name bound once to a
                # function reference stands for that function.
                local_refs: dict[str, Ref] = {}
                rebound: set[str] = set()
                for node in ctx.scope_nodes(stmt):
                    if (
                        isinstance(node, ast.Assign)
                        and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name)
                    ):
                        local = node.targets[0].id
                        value_ref = (
                            _ref_for(node.value, aliases, class_name)
                            if isinstance(node.value, (ast.Name, ast.Attribute))
                            else None
                        )
                        if value_ref is not None and local not in local_refs:
                            local_refs[local] = value_ref
                        else:
                            rebound.add(local)
                local_tables, local_types = _scope_values(
                    ctx.scope_nodes(stmt), aliases, class_name
                )
                for param, ref in _param_types(stmt, aliases).items():
                    if param not in rebound and param not in local_refs:
                        local_types.setdefault(param, ref)
                local_bound = set(local_refs) | rebound | set(sources)
                for node in ctx.scope_nodes(stmt):
                    if not isinstance(node, ast.Call):
                        continue
                    refs: list[Ref] = []
                    ref = _ref_for(node.func, aliases, class_name)
                    if ref is not None:
                        refs.append(ref)
                    if (
                        isinstance(node.func, ast.Name)
                        and node.func.id in local_refs
                        and node.func.id not in rebound
                    ):
                        refs.append(local_refs[node.func.id])
                    table = _called_table(node.func)
                    if table is not None:
                        refs.extend(
                            local_tables[table] if table in local_tables
                            else tables.get(table, [])
                        )
                    # A method call on an object whose class is known:
                    # `OPS.wipe(p)` after `OPS = Ops()`, `self.store.purge(p)`
                    # after `self.store = Store()` -- the class may live in
                    # another file and the method in one of its bases.
                    func = node.func
                    if isinstance(func, ast.Attribute):
                        receiver = func.value
                        built_by: Ref | None = None
                        if isinstance(receiver, ast.Call):
                            # `Ops().wipe(p)`, `ops.Ops().wipe(p)`
                            built_by = _built_by(receiver, aliases, class_name)
                        elif isinstance(receiver, ast.Name):
                            built_by = local_types.get(receiver.id) or (
                                module_types.get(receiver.id)
                                if receiver.id not in local_bound else None
                            )
                        elif (
                            isinstance(receiver, ast.Attribute)
                            and isinstance(receiver.value, ast.Name)
                            and receiver.value.id == "self"
                            and class_name is not None
                        ):
                            built_by = self_types.get(class_name, {}).get(receiver.attr)
                        if built_by is not None:
                            refs.append(("on", f"{built_by[0]}:{built_by[1]}", func.attr))
                    prefix_ = _dynamic_method_prefix(func, class_name)
                    if prefix_ is not None and class_name is not None:
                        refs.append(("prefix", class_name, prefix_))
                    # Functions handed over as callbacks run as a result of
                    # this call: to_thread(helper), executor.submit(job).
                    for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                        if isinstance(arg, ast.Name):
                            cb = _ref_for(arg, aliases, class_name)
                            if cb is not None:
                                refs.append(cb)
                    if refs:
                        gated = analyzer.is_dominated(node, stmt, exclude_params=False)
                        strict = analyzer.is_dominated(node, stmt, exclude_params=True)
                        handled = protection(node, ctx.parents) == "handled"
                        site = (node.lineno, node.col_offset)
                        slots = arg_slots(node)
                        info.edges.extend(
                            Edge(r, site, gated, strict, handled, slots) for r in refs
                        )
                    registrations.extend(_registration_refs(node, aliases, decorators))
                visit(ctx.direct_defs(stmt), f"{prefix}{stmt.name}.", None, False, key)

    visit(ctx.direct_defs(tree), "", None, False, None)

    # Module-level and class-level registrations and tool tables. A table
    # named for functions (`available_functions = {...}`) is a tool table in
    # a file that reads model tool calls (`message.tool_calls`), the OpenAI
    # function-calling shape.
    table_words = {"tool", "tools"}
    if any(
        isinstance(n, ast.Attribute) and n.attr in ("tool_calls", "function_call")
        for n in ctx.all_nodes
    ):
        table_words |= {"function", "functions"}
    for node in ctx.scope_nodes(tree):
        if isinstance(node, ast.Call):
            registrations.extend(_registration_refs(node, aliases, decorators))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                name = dotted_name(target) if isinstance(target, (ast.Name, ast.Attribute)) else None
                if name and word_tokens(name) & table_words:
                    registrations.extend(_value_refs(node.value, aliases, None))

    return FileSummary(
        path=ctx.path,
        module=module,
        functions=functions,
        toplevel=toplevel,
        classes=classes,
        nested=nested,
        aliases=aliases,
        registrations=registrations,
        class_bases=class_bases,
        instances=module_types,
    )


def _is_approval_decorator(fn: FunctionNode, ctx: "FileContext") -> bool:
    """True if `fn` is a decorator (or decorator factory) whose wrapper calls
    the wrapped function only behind an approval check:

        def policy_checked(func):
            def wrapper(*args, **kwargs):
                if not request_approval(func.__name__, args):
                    raise PermissionError
                return func(*args, **kwargs)
            return wrapper

    The wrapped function is any parameter of `fn` or of a function nested
    between `fn` and the wrapper (a factory's inner decorator)."""
    from checkride.approval import _function_params

    def search(outer: ast.AST, wrapped: frozenset[str], depth: int) -> bool:
        for inner in ctx.direct_defs(outer):
            if not isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ctx.scope_nodes(inner):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in wrapped
                    and ctx.approval.is_dominated(node, inner, exclude_params=False)
                ):
                    return True
            if depth < 2 and search(inner, wrapped | _function_params(inner), depth + 1):
                return True
        return False

    params = _function_params(fn)
    return bool(params) and search(fn, params, 1)


def _is_stub(fn: FunctionNode, aliases: dict[str, str]) -> bool:
    """Abstract methods, protocol stubs and properties: code the model can
    never execute as a tool body."""
    for dec in fn.decorator_list:
        name = dotted_name(dec.func if isinstance(dec, ast.Call) else dec, aliases)
        if name and name.rsplit(".", 1)[-1] in (
            "abstractmethod", "property", "overload", "cached_property"
        ):
            return True
    body = [
        s for s in fn.body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
    ]
    if not body:
        return True
    if len(body) == 1:
        stmt = body[0]
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Raise) and stmt.exc is not None:
            exc = stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc
            return dotted_name(exc) == "NotImplementedError"
    return False


# -- whole-program index ----------------------------------------------------


@dataclass
class ProgramIndex:
    """The cross-file answers each FileContext consults."""

    scope: str
    entries: set[Key]
    reachable: set[Key]
    gated: set[Key]
    protected: set[Key]
    # (path, lineno, col) of calls that resolved to a scanned function.
    resolved_sites: set[tuple[str, int, int]]
    logs_closure: set[Key]
    rate_closure: set[Key]
    qualnames: dict[Key, str]
    # Parameters (and, for closures, outer names) whose values the model
    # chooses: a tool's own, and a helper's that some reachable call fills
    # from them. None of them can count as approval.
    model_params: dict[Key, frozenset[str]] = field(default_factory=dict)

    @classmethod
    def build(
        cls,
        summaries: list[FileSummary],
        scope: str = "tools",
        extra_entry_points: tuple[str, ...] = (),
    ) -> "ProgramIndex":
        funcs: dict[Key, FuncInfo] = {}
        file_of: dict[Key, FileSummary] = {}
        dotted: dict[str, list[Key]] = {}
        class_index: dict[str, tuple[FileSummary, str]] = {}
        instance_index: dict[str, tuple[FileSummary, Ref]] = {}
        by_name: dict[str, dict[str, list[Key]]] = {}  # path -> name -> keys

        for summary in summaries:
            parts = summary.module.split(".") if summary.module else []
            suffixes = [".".join(parts[i:]) for i in range(len(parts))] or [""]
            names = by_name.setdefault(summary.path, {})
            for key, info in summary.functions.items():
                funcs[key] = info
                file_of[key] = summary
                names.setdefault(info.name, []).append(key)
                if info.parent is None:
                    for suffix in suffixes:
                        full = f"{suffix}.{info.qualname}" if suffix else info.qualname
                        dotted.setdefault(full, []).append(key)
            for class_name, methods in summary.classes.items():
                init = methods.get("__init__")
                for suffix in suffixes:
                    full = f"{suffix}.{class_name}" if suffix else class_name
                    class_index.setdefault(full, (summary, class_name))
                    if init is not None:
                        dotted.setdefault(full, []).append(init)
            for name, built_by in summary.instances.items():
                for suffix in suffixes:
                    full = f"{suffix}.{name}" if suffix else name
                    instance_index.setdefault(full, (summary, built_by))

        def find_class(ref: Ref, summary: FileSummary) -> tuple[FileSummary, str] | None:
            kind, a, _ = ref
            if kind == "name" and a in summary.classes:
                return summary, a
            if kind == "dotted":
                return class_index.get(a)
            return None

        def find_method(
            summary: FileSummary, class_name: str, method: str,
            seen: frozenset[tuple[str, str]] = frozenset(),
        ) -> list[Key]:
            """`method` on `class_name`, or on its bases across files."""
            methods = summary.classes.get(class_name, {})
            if method in methods:
                return [methods[method]]
            seen = seen | {(summary.path, class_name)}
            for base in summary.class_bases.get(class_name, []):
                found = find_class(base, summary)
                if found is not None and (found[0].path, found[1]) not in seen:
                    hits = find_method(found[0], found[1], method, seen)
                    if hits:
                        return hits
            return []

        def on_object(built_by: Ref, summary: FileSummary, method: str) -> list[Key]:
            found = find_class(built_by, summary)
            return find_method(found[0], found[1], method) if found is not None else []

        def resolve(ref: Ref, summary: FileSummary, caller: FuncInfo | None) -> list[Key]:
            kind, a, b = ref
            if kind == "name":
                scope_key = caller.key if caller else None
                while scope_key is not None:
                    hit = summary.nested.get(scope_key, {}).get(a)
                    if hit is not None:
                        return [hit]
                    scope_key = funcs[scope_key].parent
                if a in summary.toplevel:
                    return [summary.toplevel[a]]
                if a in summary.classes and "__init__" in summary.classes[a]:
                    return [summary.classes[a]["__init__"]]
                return []
            if kind == "dotted":
                hits = dotted.get(a, [])
                if hits:
                    return hits
                # `pkg.ops.store.purge` (an imported object) or
                # `pkg.ops.Ops.wipe` inherited from a base class.
                owner, _, method = a.rpartition(".")
                if owner in instance_index:
                    where, built_by = instance_index[owner]
                    return on_object(built_by, where, method)
                if owner in class_index:
                    return find_method(*class_index[owner], method)
                return []
            if kind == "on":
                ref_kind, _, value = a.partition(":")
                return on_object((ref_kind, value, ""), summary, b)
            if kind == "prefix":
                return [
                    k for name, k in summary.classes.get(a, {}).items()
                    if name.startswith(b) and name != "__init__"
                ]
            if kind == "method":
                methods = summary.classes.get(a)
                if methods is not None and b in methods:
                    return [methods[b]]
                if methods is not None:
                    inherited = find_method(summary, a, b)
                    if inherited:
                        return inherited
                # Defined elsewhere in the file.
                return [
                    k for k in by_name[summary.path].get(b, [])
                    if funcs[k].class_name is not None or funcs[k].parent is None
                ]
            if kind == "attr":
                return list(by_name[summary.path].get(b, []))
            return []

        entries = {k for k, info in funcs.items() if info.entry}
        for summary in summaries:
            for ref in summary.registrations:
                entries.update(resolve(ref, summary, None))
        for wanted in extra_entry_points:
            for key, info in funcs.items():
                full = f"{file_of[key].module}.{info.qualname}"
                if wanted in (info.qualname, info.name) or full.endswith(f".{wanted}") or full == wanted:
                    entries.add(key)
        if scope == "all":
            entries |= {k for k, info in funcs.items() if info.has_sink}

        callees: dict[Key, set[Key]] = {k: set() for k in funcs}
        callers: dict[Key, list[tuple[Key, Edge]]] = {k: [] for k in funcs}
        children: dict[Key, set[Key]] = {k: set() for k in funcs}
        resolved_sites: set[tuple[str, int, int]] = set()
        for key, info in funcs.items():
            if info.parent is not None:
                children[info.parent].add(key)
            summary = file_of[key]
            for edge in info.edges:
                targets = resolve(edge.ref, summary, info)
                # Only an exact resolution means "this call runs that code";
                # a same-named method on an unknown receiver may be anything.
                if targets and edge.ref[0] in ("name", "dotted", "method", "on") and (
                    edge.ref[0] != "method" or edge.ref[1] in summary.classes
                    or edge.ref[1] in ("self", "cls")
                ):
                    resolved_sites.add((summary.path, *edge.site))
                for target in targets:
                    if target == key:
                        continue
                    callees[key].add(target)
                    callers[target].append((key, edge))

        def closure(start: Iterable[Key]) -> set[Key]:
            seen = set(start)
            queue = deque(seen)
            while queue:
                current = queue.popleft()
                for nxt in callees[current] | children[current]:
                    if nxt not in seen:
                        seen.add(nxt)
                        queue.append(nxt)
            return seen

        reachable = closure(entries) if scope != "all" else set(funcs)

        def every_path(start: set[Key], edge_ok: "Callable[[Key, Edge], bool]") -> set[Key]:
            """Functions every reachable call path into which satisfies
            `edge_ok` or comes from a function already in the set. Least
            fixed point, so call cycles never qualify by assumption; entry
            points are called by the model and never qualify through edges."""
            result = set(start)
            changed = True
            while changed:
                changed = False
                for key, info in funcs.items():
                    if key in result or key in entries or key not in reachable:
                        continue
                    incoming = [(c, e) for c, e in callers[key] if c in reachable]
                    if incoming:
                        ok = all(edge_ok(c, e) or c in result for c, e in incoming)
                    elif info.parent is not None:
                        ok = info.parent in result
                    else:
                        ok = False
                    if ok:
                        result.add(key)
                        changed = True
            return result

        # Model-chosen values flow into helper parameters: `tool(p, confirm)`
        # calling `_delete(p, confirm)` makes `_delete`'s `confirm` the model's.
        model: dict[Key, set[str]] = {k: set(funcs[k].model_params) for k in entries}
        changed = True
        while changed:
            changed = False
            for target, incoming in callers.items():
                if target in entries or target not in reachable:
                    continue
                info = funcs[target]
                offset = 1 if info.params[:1] in (("self",), ("cls",)) else 0
                for caller, edge in incoming:
                    chosen = model.get(caller)
                    if not chosen or caller not in reachable:
                        continue
                    for slot, fed in edge.args:
                        if not fed & chosen:
                            continue
                        if isinstance(slot, int):
                            index = slot + offset
                            param = info.params[index] if index < len(info.params) else None
                        else:
                            param = slot
                        if param in info.model_params and param not in model.setdefault(target, set()):
                            model[target].add(param)
                            changed = True
            # A nested function reads its enclosing function's names.
            for key, info in funcs.items():
                outer = model.get(info.parent) if info.parent is not None else None
                if outer and key in reachable and not outer <= model.setdefault(key, set()):
                    model[key] |= outer
                    changed = True
        model_params = {k: frozenset(v) for k, v in model.items() if v}

        approval_decorators = {k for k, info in funcs.items() if info.approval_decorator}
        decorated_by_approval = {
            key for key, info in funcs.items()
            if any(
                target in approval_decorators
                for ref in info.decorator_refs
                for target in resolve(ref, file_of[key], None)
            )
        }
        gated = every_path(
            {k for k, info in funcs.items() if info.approval_decorated}
            | decorated_by_approval,
            # shortcut: a caller with any model-chosen parameter is judged with
            # all of its parameters excluded, not only those; record per-edge
            # gating names if a trusted parameter gate shows up as a finding.
            lambda c, e: e.gated_strict if c in entries or c in model_params else e.gated,
        )
        protected = every_path(set(), lambda c, e: e.handled)

        logs_closure: set[Key] = set()
        rate_closure: set[Key] = set()
        for entry in entries:
            members = closure([entry])
            if any(funcs[m].logs for m in members):
                logs_closure.add(entry)
            if any(funcs[m].rate for m in members):
                rate_closure.add(entry)

        return cls(
            scope=scope,
            entries=entries,
            reachable=reachable,
            gated=gated,
            protected=protected,
            resolved_sites=resolved_sites,
            logs_closure=logs_closure,
            rate_closure=rate_closure,
            qualnames={k: info.qualname for k, info in funcs.items()},
            model_params=model_params,
        )
