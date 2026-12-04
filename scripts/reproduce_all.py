"""Single deterministic reproducibility orchestrator for F3-Firewall v1.0.0 (GitHub / Zenodo / arXiv).

Executes end-to-end 6-stage verification under strict warnings-as-errors (-W error):
  1. Static AST Audit across src/, tests/, scripts/:
       - 100% strict type annotations on all functions & methods
       - 100% immutable dataclasses with frozen=True and slots=True
       - Zero regex (module 're' strictly forbidden)
       - Zero external third-party dependencies (100% Python Standard Library)
  2. Full Unit & Integration Test Suite (33 tests including real OS stdio subprocess IPC & Control-Plane QoS)
  3. 3-Regime Scientific Stress Benchmark (scripts/run_poc_benchmark.py)
  4. Definitive Paper Evaluation (scripts/run_paper_evaluation.py: V6 + 4-Regime CPU/SMT/Self-QoS + Real IPC)
  5. Deterministic LaTeX Macros, Booktabs Tables, arXiv main.bbl & PT-BR Report Generation (scripts/generate_paper_macros.py)
  6. LaTeX/.bbl/PT-BR Audit, 1:1 JSON Reconciliation & arXiv Tarball Packaging (scripts/verify_paper_reconciliation.py)
  + Final SHA-256 Reproducibility Manifest over all generated files in artifacts/
"""

from __future__ import annotations

import ast
import hashlib
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

_REPO_ROOT: Path = Path(__file__).resolve().parents[1]
_AUDIT_DIRS: tuple[Path, ...] = (
    _REPO_ROOT / "src",
    _REPO_ROOT / "tests",
    _REPO_ROOT / "scripts",
)
_ARTIFACTS_DIR: Path = _REPO_ROOT / "artifacts"


@dataclass(frozen=True, slots=True)
class AstAuditReport:
    """Immutable result of the static AST compliance audit."""

    files_checked: int
    functions_checked: int
    dataclasses_checked: int
    regex_imports_found: int
    external_deps_found: int
    violations: tuple[str, ...]

    @property
    def passed(self) -> bool:
        """Return True iff zero AST compliance violations were detected."""
        return len(self.violations) == 0


@dataclass(frozen=True, slots=True)
class ArtifactDigest:
    """Immutable SHA-256 manifest entry for a single generated artifact file."""

    relative_path: str
    size_bytes: int
    sha256: str


def _collect_local_module_names() -> frozenset[str]:
    names: set[str] = {"f3_firewall"}
    for folder in (_REPO_ROOT / "scripts", _REPO_ROOT / "tests"):
        if folder.is_dir():
            for py_file in folder.glob("*.py"):
                names.add(py_file.stem)
    return frozenset(names)


def _is_dataclass_decorator(dec: ast.expr) -> tuple[bool, ast.Call | None]:
    if isinstance(dec, ast.Name) and dec.id == "dataclass":
        return True, None
    if isinstance(dec, ast.Attribute) and dec.attr == "dataclass":
        return True, None
    if isinstance(dec, ast.Call):
        fn = dec.func
        if isinstance(fn, ast.Name) and fn.id == "dataclass":
            return True, dec
        if isinstance(fn, ast.Attribute) and fn.attr == "dataclass":
            return True, dec
    return False, None


def _kw_is_true(call_node: ast.Call, kw_name: str) -> bool:
    for kw in call_node.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def run_static_ast_audit() -> AstAuditReport:
    """Audit all Python files in src/, tests/, and scripts/ for strict v1.0.0 invariants."""
    stdlib_modules: frozenset[str] = frozenset(sys.stdlib_module_names)
    local_modules: frozenset[str] = _collect_local_module_names()

    py_files: list[Path] = []
    for base in _AUDIT_DIRS:
        if base.is_dir():
            py_files.extend(sorted(base.rglob("*.py")))

    violations: list[str] = []
    functions_checked = 0
    dataclasses_checked = 0
    regex_imports = 0
    external_deps = 0

    for py_path in py_files:
        rel = py_path.relative_to(_REPO_ROOT).as_posix()
        source = py_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel)

        # Build parent map so we know whether a function is a method inside a class.
        parent_map: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parent_map[child] = parent

        for node in ast.walk(tree):
            # 1. Check imports: zero 're' and zero third-party packages.
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top == "re":
                        regex_imports += 1
                        violations.append(f"{rel}:{node.lineno}: Proibido importar modulo 're'.")
                    elif top not in stdlib_modules and top not in local_modules:
                        external_deps += 1
                        violations.append(
                            f"{rel}:{node.lineno}: Dependencia externa nao permitida: '{top}'."
                        )
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".", 1)[0]
                    if top == "re":
                        regex_imports += 1
                        violations.append(f"{rel}:{node.lineno}: Proibido importar de 're'.")
                    elif top not in stdlib_modules and top not in local_modules:
                        external_deps += 1
                        violations.append(
                            f"{rel}:{node.lineno}: Dependencia externa nao permitida: '{top}'."
                        )

            # 2. Check all functions & methods for 100% strict type annotations.
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions_checked += 1
                is_method = isinstance(parent_map.get(node), ast.ClassDef)
                if node.returns is None:
                    violations.append(
                        f"{rel}:{node.lineno}: Funcao '{node.name}' sem anotacao de retorno."
                    )

                all_args: list[ast.arg] = (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                )
                if node.args.vararg is not None:
                    all_args.append(node.args.vararg)
                if node.args.kwarg is not None:
                    all_args.append(node.args.kwarg)

                for idx, arg in enumerate(all_args):
                    if is_method and idx == 0 and arg.arg in ("self", "cls"):
                        continue
                    if arg.annotation is None:
                        violations.append(
                            f"{rel}:{node.lineno}: Parametro '{arg.arg}' em '{node.name}' sem type hint."
                        )

            # 3. Check all @dataclass definitions for frozen=True and slots=True.
            elif isinstance(node, ast.ClassDef):
                for dec in node.decorator_list:
                    is_dc, call_node = _is_dataclass_decorator(dec)
                    if is_dc:
                        dataclasses_checked += 1
                        if call_node is None or not _kw_is_true(call_node, "frozen") or not _kw_is_true(
                            call_node, "slots"
                        ):
                            violations.append(
                                f"{rel}:{node.lineno}: Dataclass '{node.name}' deve declarar frozen=True e slots=True."
                            )

    return AstAuditReport(
        files_checked=len(py_files),
        functions_checked=functions_checked,
        dataclasses_checked=dataclasses_checked,
        regex_imports_found=regex_imports,
        external_deps_found=external_deps,
        violations=tuple(violations),
    )


def _run_stage(title: str, cmd: list[str]) -> tuple[bool, float]:
    print("\n" + "=" * 100)
    print(f"ETAPA: {title}")
    print(f"COMANDO: {' '.join(cmd)}")
    print("=" * 100)
    t0 = time.perf_counter()
    completed = subprocess.run(cmd, cwd=str(_REPO_ROOT), check=False)
    elapsed = time.perf_counter() - t0
    ok = completed.returncode == 0
    print(f"--> Resultado [{title}]: {'PASS' if ok else 'FAIL'} (exit={completed.returncode}, {elapsed:.2f}s)")
    return ok, elapsed


def compute_artifacts_manifest() -> list[ArtifactDigest]:
    """Compute sorted SHA-256 digests of all files present in artifacts/."""
    entries: list[ArtifactDigest] = []
    if not _ARTIFACTS_DIR.is_dir():
        return entries
    for file_path in sorted(_ARTIFACTS_DIR.rglob("*")):
        if not file_path.is_file():
            continue
        raw = file_path.read_bytes()
        entries.append(
            ArtifactDigest(
                relative_path=file_path.relative_to(_REPO_ROOT).as_posix(),
                size_bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
            )
        )
    return entries


def main() -> int:
    """Run full scientific reproducibility pipeline for F3-Firewall v1.0.0."""
    t_total0 = time.perf_counter()
    print("=" * 100)
    print("F3-FIREWALL v1.0.0 — PIPELINE DETERMINISTICO DE REPRODUTIBILIDADE (GITHUB / ZENODO / ARXIV)")
    print("=" * 100)

    # Stage 1: Static AST Audit
    print("\n[1/6] Executando Auditoria Estatica AST (tipagem 100%, frozen+slots, zero regex, zero deps externas)...")
    ast_report = run_static_ast_audit()
    print(
        f"AST AUDIT SUMMARY: files={ast_report.files_checked} | "
        f"functions_typed={ast_report.functions_checked} | "
        f"dataclasses_frozen_slots={ast_report.dataclasses_checked} | "
        f"regex_imports={ast_report.regex_imports_found} | "
        f"external_deps={ast_report.external_deps_found} | "
        f"status={'PASS (0 violacoes)' if ast_report.passed else 'FAIL'}"
    )
    if not ast_report.passed:
        for v in ast_report.violations:
            print(f"  [AST VIOLATION] {v}")
        return 1

    # Stage 2: Full Unit & Integration Test Suite (33 tests)
    ok_tests, _ = _run_stage(
        "2/6 Suite Completa de Testes Unitarios & Integracao (33 testes, inclui IPC stdio real & Self-QoS)",
        [sys.executable, "-W", "error", "-m", "unittest", "discover", "-s", "tests", "-v"],
    )
    if not ok_tests:
        return 1

    # Stage 3: 3-Regime Stress Benchmark
    ok_bench, _ = _run_stage(
        "3/6 Stress Benchmark Cientifico de 3 Regimes (IC 95% Wilson)",
        [sys.executable, "-W", "error", "scripts/run_poc_benchmark.py"],
    )
    if not ok_bench:
        return 1

    # Stage 4: Definitive Paper Evaluation (V6 + 4-Regime CPU/SMT/Self-QoS + Real Windows stdio IPC)
    ok_paper, _ = _run_stage(
        "4/6 Experimento Definitivo do Artigo (V6 + 4 Regimes CPU/SMT/Self-QoS + IPC Real Windows)",
        [sys.executable, "-W", "error", "scripts/run_paper_evaluation.py"],
    )
    if not ok_paper:
        return 1

    # Stage 5: Deterministic LaTeX Macros, Tables, arXiv main.bbl & PT-BR Technical Report Generation
    ok_macros, _ = _run_stage(
        "5/6 Geracao Deterministica de Macros, Tabelas, main.bbl e Relatorio PT-BR",
        [sys.executable, "-W", "error", "scripts/generate_paper_macros.py"],
    )
    if not ok_macros:
        return 1

    # Stage 6: LaTeX/.bbl/PT-BR Audit, 1:1 Reconciliation & arXiv Tarball Packaging
    ok_verify, _ = _run_stage(
        "6/6 Verificacao Sintatica LaTeX/main.bbl/PT-BR, Reconciliacao 1:1 e Empacotamento arXiv (.tar.gz)",
        [sys.executable, "-W", "error", "scripts/verify_paper_reconciliation.py"],
    )
    if not ok_verify:
        return 1

    # Final SHA-256 Reproducibility Manifest
    manifest = compute_artifacts_manifest()
    total_elapsed = time.perf_counter() - t_total0

    print("\n" + "=" * 100)
    print("MANIFESTO FINAL DE REPRODUTIBILIDADE — HASHES SHA-256 DOS ARTEFATOS (artifacts/)")
    print("=" * 100)
    print(f"{'Artefato':<52} | {'Bytes':>10} | {'SHA-256'}")
    print("-" * 100)
    for item in manifest:
        print(f"{item.relative_path:<52} | {item.size_bytes:>10,d} | {item.sha256}")
    print("=" * 100)
    print(
        f"REPRODUCIBILITY PIPELINE COMPLETED: ALL 6 STAGES PASSED | "
        f"artifacts={len(manifest)} | total_time={total_elapsed:.2f}s"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
