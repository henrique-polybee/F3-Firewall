"""Deterministic LaTeX syntax verifier, 1:1 numerical reconciler, and arXiv packager (100% stdlib, zero regex).

Validates automatically:
  (a) Exact brace { } balancing and \\begin{...} / \\end{...} nesting across .tex and main.bbl files;
  (b) 100% existence of every \\FThree... macro invoked in main.tex / generated_tables.tex inside generated_metrics.tex;
  (c) 100% bijection between \\cite{...} keys in main.tex, paper/references.bib, and \\bibitem{...} in paper/main.bbl,
      plus valid-character verification and 1:1 compiled .bbl sync, and 100% \\ref{...} in \\label{...};
  (d) Absence of unescaped LaTeX special characters (% inline, _ outside math/exempt cmds, & outside tabular/math);
  (e) Exact 1:1 numerical reconciliation of paper/generated_metrics.tex and paper/relatorio_tecnico_ptbr.md
      against artifacts/paper_evaluation_v1.json;
  (f) Deterministic packaging of artifacts/arxiv_submission_f3_firewall_v1.tar.gz with the 4 compilable
      arXiv files (main.tex with \\pdfoutput=1 on line 1, pre-compiled main.bbl, generated_metrics.tex,
      and generated_tables.tex) at archive root (excluding references.bib per arXiv AutoTeX guidelines).
"""

from __future__ import annotations

import gzip
import io
import json
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REPO_ROOT: Path = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR: Path = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from generate_paper_macros import (
    build_metrics_specs,
    extract_arxiv_submit_abstract,
    render_arxiv_submit_fields,
    render_main_bbl,
    render_relatorio_tecnico_ptbr,
)

_PAPER_DIR: Path = _REPO_ROOT / "paper"
_ARTIFACTS_DIR: Path = _REPO_ROOT / "artifacts"
_EVAL_JSON_PATH: Path = _ARTIFACTS_DIR / "paper_evaluation_v1.json"
_CONTRACT_JSON_PATH: Path = _REPO_ROOT / "contracts" / "default_polybee_mcp_contract.json"
_MAIN_TEX_PATH: Path = _PAPER_DIR / "main.tex"
_METRICS_TEX_PATH: Path = _PAPER_DIR / "generated_metrics.tex"
_TABLES_TEX_PATH: Path = _PAPER_DIR / "generated_tables.tex"
_BIB_PATH: Path = _PAPER_DIR / "references.bib"
_BBL_PATH: Path = _PAPER_DIR / "main.bbl"
_RELATORIO_PTBR_PATH: Path = _PAPER_DIR / "relatorio_tecnico_ptbr.md"
_ARXIV_SUBMIT_FIELDS_PATH: Path = _ARTIFACTS_DIR / "arxiv_submit_fields.txt"
_ARXIV_TARBALL_PATH: Path = _ARTIFACTS_DIR / "arxiv_submission_f3_firewall_v1.tar.gz"
_ARXIV_ABSTRACT_MAX_CHARS: int = 1920

_EXEMPT_UNDERSCORE_CMDS: frozenset[str] = frozenset(
    {
        "url",
        "href",
        "label",
        "ref",
        "eqref",
        "cite",
        "bibitem",
        "input",
        "include",
        "includegraphics",
        "bibliography",
        "bibliographystyle",
        "usepackage",
        "documentclass",
        "definecolor",
        "DeclareCaptionLabelSeparator",
        "captionsetup",
    }
)
_ALIGNMENT_ENVS: frozenset[str] = frozenset({"tabular", "tabular*", "align", "align*", "aligned", "cases"})
_MATH_ENVS: frozenset[str] = frozenset({"equation", "equation*", "align", "align*", "gather", "gather*"})


@dataclass(frozen=True, slots=True)
class VerificationSummary:
    """Immutable report of the LaTeX syntax, .bbl, PT-BR report, and arXiv packaging verification."""

    tex_files_checked: int
    macros_defined: int
    macros_invoked_unique: int
    citations_verified_unique: int
    bbl_entries_verified: int
    labels_defined: int
    refs_verified_unique: int
    reconciled_metrics: int
    relatorio_ptbr_reconciled: bool
    arxiv_submit_fields_reconciled: bool
    arxiv_abstract_chars: int
    tarball_bytes: int
    tarball_members: tuple[str, ...]
    errors: tuple[str, ...]

    @property
    def passed(self) -> bool:
        """Return True iff zero verification errors occurred."""
        return len(self.errors) == 0


def _is_escaped(text: str, index: int) -> bool:
    """Return True if text[index] is preceded by an odd count of backslashes."""
    bs = 0
    j = index - 1
    while j >= 0 and text[j] == "\\":
        bs += 1
        j -= 1
    return (bs % 2) == 1


def _read_brace_group(text: str, open_brace_idx: int) -> tuple[str, int]:
    """Read balanced {...} content starting at open_brace_idx; returns (inner, next_idx)."""
    if open_brace_idx >= len(text) or text[open_brace_idx] != "{":
        raise ValueError(f"Esperado '{{' no indice {open_brace_idx}.")
    depth = 0
    i = open_brace_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "{" and not _is_escaped(text, i):
            depth += 1
        elif ch == "}" and not _is_escaped(text, i):
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : i], i + 1
        i += 1
    raise ValueError(f"Chave '{{' aberta no indice {open_brace_idx} nao foi fechada.")


def _strip_comments_and_check_inline_percent(
    content: str,
    filename: str,
    errors: list[str],
) -> str:
    """Strip TeX comments line-by-line while flagging suspicious inline unescaped '%'."""
    cleaned_lines: list[str] = []
    in_lstlisting = False
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if stripped.startswith("\\begin{lstlisting}"):
            in_lstlisting = True
            cleaned_lines.append(raw_line)
            continue
        if in_lstlisting:
            cleaned_lines.append(raw_line)
            if "\\end{lstlisting}" in stripped:
                in_lstlisting = False
            continue
        if stripped.startswith("%"):
            cleaned_lines.append("")
            continue

        # Scan for unescaped '%'
        cut_idx: int | None = None
        for idx, ch in enumerate(raw_line):
            if ch == "%" and not _is_escaped(raw_line, idx):
                cut_idx = idx
                break
        if cut_idx is not None:
            trailing = raw_line[cut_idx + 1 :].strip()
            if trailing:
                errors.append(
                    f"{filename}:{lineno}: Caractere '%' nao escapado seguido de texto inline ('{trailing[:40]}')."
                )
            cleaned_lines.append(raw_line[:cut_idx])
        else:
            cleaned_lines.append(raw_line)
    return "\n".join(cleaned_lines)


def _check_braces_and_environments(
    cleaned_text: str,
    filename: str,
    errors: list[str],
) -> None:
    """Validate exact { } brace balance and \\begin{...} / \\end{...} stack matching."""
    brace_depth = 0
    env_stack: list[tuple[str, int]] = []
    in_lstlisting = False

    lines = cleaned_text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if in_lstlisting:
            if "\\end{lstlisting}" in line:
                in_lstlisting = False
                if not env_stack or env_stack[-1][0] != "lstlisting":
                    errors.append(f"{filename}:{lineno}: \\end{{lstlisting}} sem \\begin correspondente.")
                else:
                    env_stack.pop()
            continue

        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch == "\\" and not _is_escaped(line, i):
                # Parse control word
                j = i + 1
                while j < n and line[j].isalpha():
                    j += 1
                cmd = line[i + 1 : j]
                if cmd in ("begin", "end") and j < n and line[j] == "{":
                    try:
                        env_name, next_i = _read_brace_group(line, j)
                    except ValueError as exc:
                        errors.append(f"{filename}:{lineno}: {exc}")
                        break
                    if cmd == "begin":
                        env_stack.append((env_name, lineno))
                        if env_name == "lstlisting":
                            in_lstlisting = True
                            break
                    else:
                        if not env_stack:
                            errors.append(
                                f"{filename}:{lineno}: \\end{{{env_name}}} encontrado com pilha vazia."
                            )
                        elif env_stack[-1][0] != env_name:
                            top_env, top_line = env_stack.pop()
                            errors.append(
                                f"{filename}:{lineno}: \\end{{{env_name}}} fecha \\begin{{{top_env}}} (linha {top_line})."
                            )
                        else:
                            env_stack.pop()
                    i = next_i
                    continue
                i = max(j, i + 2)
                continue

            if ch == "{" and not _is_escaped(line, i):
                brace_depth += 1
            elif ch == "}" and not _is_escaped(line, i):
                brace_depth -= 1
                if brace_depth < 0:
                    errors.append(f"{filename}:{lineno}: Chave '}}' extra sem '{{' correspondente.")
                    brace_depth = 0
            i += 1

    if brace_depth != 0:
        errors.append(f"{filename}: Desbalanceamento final de chaves (saldo={brace_depth}).")
    for env_name, start_line in env_stack:
        errors.append(f"{filename}:{start_line}: Ambiente \\begin{{{env_name}}} nao fechado.")


def _check_unescaped_specials(
    cleaned_text: str,
    filename: str,
    errors: list[str],
) -> None:
    """Validate absence of unescaped '_' outside math/exempt cmds and '&' outside tabular/math."""
    in_lstlisting = False
    in_inline_math = False
    env_stack: list[str] = []

    for lineno, line in enumerate(cleaned_text.splitlines(), start=1):
        if in_lstlisting:
            if "\\end{lstlisting}" in line:
                in_lstlisting = False
                if env_stack and env_stack[-1] == "lstlisting":
                    env_stack.pop()
            continue

        i = 0
        n = len(line)
        while i < n:
            ch = line[i]

            if ch == "\\" and not _is_escaped(line, i):
                j = i + 1
                while j < n and line[j].isalpha():
                    j += 1
                cmd = line[i + 1 : j]
                if cmd in ("begin", "end") and j < n and line[j] == "{":
                    try:
                        env_name, next_i = _read_brace_group(line, j)
                    except ValueError:
                        i = j + 1
                        continue
                    if cmd == "begin":
                        env_stack.append(env_name)
                        if env_name == "lstlisting":
                            in_lstlisting = True
                            break
                    elif env_stack and env_stack[-1] == env_name:
                        env_stack.pop()
                    i = next_i
                    continue

                if cmd in _EXEMPT_UNDERSCORE_CMDS:
                    k = j
                    # Optional [...] argument
                    if k < n and line[k] == "[":
                        close_br = line.find("]", k + 1)
                        if close_br != -1:
                            k = close_br + 1
                    if k < n and line[k] == "{":
                        try:
                            _, next_i = _read_brace_group(line, k)
                            i = next_i
                            continue
                        except ValueError:
                            pass

                # Skip single escaped symbol such as \_, \&, \%, \$
                i = j if j > i + 1 else i + 2
                continue

            if ch == "$" and not _is_escaped(line, i):
                in_inline_math = not in_inline_math
                i += 1
                continue

            in_math_env = any(e in _MATH_ENVS for e in env_stack)
            in_align_env = any(e in _ALIGNMENT_ENVS for e in env_stack)

            if ch == "_" and not _is_escaped(line, i):
                if not in_inline_math and not in_math_env:
                    errors.append(
                        f"{filename}:{lineno}: Caractere '_' nao escapado fora de modo matematico."
                    )
            elif ch == "&" and not _is_escaped(line, i):
                if not in_align_env:
                    errors.append(
                        f"{filename}:{lineno}: Caractere '&' nao escapado fora de ambiente tabular/align."
                    )
            i += 1


def _parse_defined_macros(metrics_tex_text: str) -> dict[str, str]:
    """Parse all \\newcommand{\\FThree...}{value} definitions from paper/generated_metrics.tex."""
    macros: dict[str, str] = {}
    prefix = "\\newcommand{\\"
    for lineno, raw_line in enumerate(metrics_tex_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("%"):
            continue
        if not line.startswith(prefix):
            continue
        close_name = line.find("}", len(prefix))
        if close_name == -1:
            raise ValueError(f"generated_metrics.tex:{lineno}: Definicao \\newcommand malformada.")
        macro_name = line[len(prefix) : close_name]
        val_start = close_name + 1
        if val_start >= len(line) or line[val_start] != "{":
            raise ValueError(f"generated_metrics.tex:{lineno}: Corpo de macro ausente para {macro_name}.")
        val_str, _ = _read_brace_group(line, val_start)
        macros[macro_name] = val_str
    return macros


def _extract_invoked_fthree_macros(cleaned_text: str) -> set[str]:
    """Extract every \\FThree[A-Za-z]+ macro invoked in a cleaned LaTeX source."""
    found: set[str] = set()
    i = 0
    n = len(cleaned_text)
    marker = "\\FThree"
    mlen = len(marker)
    while i < n:
        pos = cleaned_text.find(marker, i)
        if pos == -1:
            break
        if _is_escaped(cleaned_text, pos):
            i = pos + 1
            continue
        j = pos + mlen
        while j < n and cleaned_text[j].isalpha():
            j += 1
        found.add(cleaned_text[pos + 1 : j])
        i = j
    return found


def _extract_command_args(cleaned_text: str, cmd_name: str) -> list[str]:
    """Extract all {...} arguments of \\<cmd_name>[...]{arg} without regex."""
    results: list[str] = []
    marker = "\\" + cmd_name
    mlen = len(marker)
    i = 0
    n = len(cleaned_text)
    while i < n:
        pos = cleaned_text.find(marker, i)
        if pos == -1:
            break
        if _is_escaped(cleaned_text, pos):
            i = pos + 1
            continue
        j = pos + mlen
        # Ensure whole control word match (not prefix of longer macro)
        if j < n and cleaned_text[j].isalpha():
            i = j
            continue
        while j < n and cleaned_text[j] in (" ", "\t"):
            j += 1
        if j < n and cleaned_text[j] == "[":
            close_opt = cleaned_text.find("]", j + 1)
            if close_opt != -1:
                j = close_opt + 1
                while j < n and cleaned_text[j] in (" ", "\t"):
                    j += 1
        if j < n and cleaned_text[j] == "{":
            try:
                arg_text, next_i = _read_brace_group(cleaned_text, j)
                results.append(arg_text)
                i = next_i
                continue
            except ValueError:
                pass
        i = j
    return results


def _parse_bib_keys(bib_text: str) -> set[str]:
    """Extract all entry keys from a BibTeX file without regex."""
    keys: set[str] = set()
    for raw_line in bib_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("@"):
            continue
        brace_idx = line.find("{")
        comma_idx = line.find(",", brace_idx + 1) if brace_idx != -1 else -1
        if brace_idx != -1 and comma_idx != -1:
            entry_type = line[1:brace_idx].strip().lower()
            if entry_type in ("comment", "preamble", "string"):
                continue
            key = line[brace_idx + 1 : comma_idx].strip()
            if key:
                keys.add(key)
    return keys


def _check_bbl_valid_characters(bbl_text: str, filename: str, errors: list[str]) -> None:
    """Ensure paper/main.bbl contains strictly printable ASCII LaTeX characters (safe for AutoTeX)."""
    for lineno, line in enumerate(bbl_text.splitlines(), start=1):
        for col, ch in enumerate(line, start=1):
            code = ord(ch)
            if ch == "\t":
                continue
            if code < 0x20 or code >= 0x7F:
                errors.append(
                    f"{filename}:{lineno}:{col}: Caractere invalido em main.bbl (U+{code:04X})."
                )
                break


def _package_arxiv_tarball(
    *,
    source_files: tuple[Path, ...],
    output_tarball: Path,
) -> tuple[int, tuple[str, ...]]:
    """Create deterministic .tar.gz archive with the 4 compilable LaTeX/BBL files at root."""
    output_tarball.parent.mkdir(parents=True, exist_ok=True)
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for src in source_files:
            raw = src.read_bytes()
            info = tarfile.TarInfo(name=src.name)
            info.size = len(raw)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(raw))

    tar_bytes = tar_buf.getvalue()
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gzf:
        gzf.write(tar_bytes)

    final_bytes = gz_buf.getvalue()
    output_tarball.write_bytes(final_bytes)

    # Verify archive integrity immediately by re-reading root entries.
    expected_names = [p.name for p in source_files]
    with tarfile.open(output_tarball, mode="r:gz") as tf_check:
        actual_names = tf_check.getnames()
        if actual_names != expected_names:
            raise RuntimeError(
                f"Tarball arXiv inconsistente: esperado {expected_names}, obtido {actual_names}."
            )
        for src in source_files:
            member = tf_check.extractfile(src.name)
            if member is None or member.read() != src.read_bytes():
                raise RuntimeError(f"Conteudo divergente no tarball arXiv para '{src.name}'.")

    return len(final_bytes), tuple(actual_names)


def verify_and_package_paper() -> VerificationSummary:
    """Execute full LaTeX/.bbl/PT-BR syntax audit, 1:1 JSON reconciliation, and arXiv tarball build."""
    errors: list[str] = []
    required_paths: tuple[Path, ...] = (
        _EVAL_JSON_PATH,
        _CONTRACT_JSON_PATH,
        _MAIN_TEX_PATH,
        _METRICS_TEX_PATH,
        _TABLES_TEX_PATH,
        _BIB_PATH,
        _BBL_PATH,
        _RELATORIO_PTBR_PATH,
        _ARXIV_SUBMIT_FIELDS_PATH,
    )
    for path in required_paths:
        if not path.is_file():
            errors.append(f"Arquivo obrigatorio ausente: {path.relative_to(_REPO_ROOT).as_posix()}")
    if errors:
        return VerificationSummary(0, 0, 0, 0, 0, 0, 0, 0, False, False, 0, 0, (), tuple(errors))

    main_raw = _MAIN_TEX_PATH.read_text(encoding="utf-8")
    metrics_raw = _METRICS_TEX_PATH.read_text(encoding="utf-8")
    tables_raw = _TABLES_TEX_PATH.read_text(encoding="utf-8")
    bib_raw = _BIB_PATH.read_text(encoding="utf-8")
    bbl_raw = _BBL_PATH.read_text(encoding="utf-8")
    relatorio_raw = _RELATORIO_PTBR_PATH.read_text(encoding="utf-8")
    arxiv_fields_raw = _ARXIV_SUBMIT_FIELDS_PATH.read_text(encoding="utf-8")

    # Verify mandatory arXiv AutoTeX pdflatex directive on line 1 of paper/main.tex
    main_lines = main_raw.splitlines()
    valid_pdfoutput_directives = (
        "\\pdfoutput=1",
        "\\ifdefined\\pdfoutput\\pdfoutput=1\\fi",
        "\\ifdefined\\XeTeXversion\\else\\pdfoutput=1\\fi",
    )
    if not main_lines or main_lines[0].strip() not in valid_pdfoutput_directives:
        errors.append(
            "paper/main.tex:1: Diretiva obrigatoria '\\pdfoutput=1' (ou '\\ifdefined\\pdfoutput\\pdfoutput=1\\fi') ausente na linha 1."
        )

    # (a) & (d) Strip comments, check inline %, check braces/environments, check unescaped specials
    tex_items: tuple[tuple[str, str], ...] = (
        ("paper/main.tex", main_raw),
        ("paper/generated_metrics.tex", metrics_raw),
        ("paper/generated_tables.tex", tables_raw),
        ("paper/main.bbl", bbl_raw),
    )
    cleaned_map: dict[str, str] = {}
    for rel_name, raw_text in tex_items:
        cleaned = _strip_comments_and_check_inline_percent(raw_text, rel_name, errors)
        cleaned_map[rel_name] = cleaned
        _check_braces_and_environments(cleaned, rel_name, errors)
        _check_unescaped_specials(cleaned, rel_name, errors)

    # Validate printable ASCII characters and deterministic sync on paper/main.bbl
    _check_bbl_valid_characters(bbl_raw, "paper/main.bbl", errors)
    expected_bbl = render_main_bbl(bib_raw)
    if bbl_raw != expected_bbl:
        errors.append(
            "paper/main.bbl nao coincide 1:1 com a compilacao deterministica de paper/references.bib."
        )

    # (b) Verify 100% of invoked \FThree... macros exist in generated_metrics.tex
    defined_macros = _parse_defined_macros(metrics_raw)
    invoked_main = _extract_invoked_fthree_macros(cleaned_map["paper/main.tex"])
    invoked_tables = _extract_invoked_fthree_macros(cleaned_map["paper/generated_tables.tex"])
    all_invoked = invoked_main | invoked_tables
    for macro in sorted(all_invoked):
        if macro not in defined_macros:
            errors.append(
                f"Macro '\\{macro}' invocada em main.tex/generated_tables.tex nao existe em generated_metrics.tex."
            )

    # (c) Verify 100% correspondence between \cite{...}, references.bib, and \bibitem{...} in main.bbl
    bib_keys = _parse_bib_keys(bib_raw)
    bbl_item_list = _extract_command_args(cleaned_map["paper/main.bbl"], "bibitem")
    bbl_keys: set[str] = set()
    for bk in bbl_item_list:
        clean_bk = bk.strip()
        if clean_bk in bbl_keys:
            errors.append(f"Entrada '\\bibitem{{{clean_bk}}}' duplicada em paper/main.bbl.")
        bbl_keys.add(clean_bk)

    combined_doc = cleaned_map["paper/main.tex"] + "\n" + cleaned_map["paper/generated_tables.tex"]

    cite_groups = _extract_command_args(combined_doc, "cite")
    cited_keys: set[str] = set()
    for group in cite_groups:
        for raw_key in group.split(","):
            key = raw_key.strip()
            if key:
                cited_keys.add(key)
                if key not in bib_keys:
                    errors.append(f"Chave de citacao '\\cite{{{key}}}' ausente em paper/references.bib.")
                if key not in bbl_keys:
                    errors.append(f"Chave de citacao '\\cite{{{key}}}' ausente em paper/main.bbl.")

    for extra_bbl in sorted(bbl_keys - cited_keys):
        errors.append(
            f"Entrada '\\bibitem{{{extra_bbl}}}' em paper/main.bbl nao foi citada em paper/main.tex."
        )
    for missing_bbl in sorted(bib_keys - bbl_keys):
        errors.append(
            f"Chave '{missing_bbl}' de paper/references.bib nao possui '\\bibitem' em paper/main.bbl."
        )

    defined_labels = set(_extract_command_args(combined_doc, "label"))
    ref_keys = set(_extract_command_args(combined_doc, "ref")) | set(
        _extract_command_args(combined_doc, "eqref")
    )
    for rk in sorted(ref_keys):
        if rk not in defined_labels:
            errors.append(f"Referencia '\\ref{{{rk}}}' nao possui '\\label{{{rk}}}' correspondente.")

    # Verify all \includegraphics{...} vector figures exist in paper/ and are valid PDFs
    graphic_args = _extract_command_args(combined_doc, "includegraphics")
    figure_paths: list[Path] = []
    seen_figs: set[str] = set()
    for raw_fig in graphic_args:
        fig_name = raw_fig.strip()
        if not fig_name:
            continue
        if not fig_name.lower().endswith((".pdf", ".png", ".jpg", ".jpeg")):
            fig_name = fig_name + ".pdf"
        fig_path = _PAPER_DIR / fig_name
        if not fig_path.is_file():
            errors.append(f"Figura referenciada em \\includegraphics ausente: paper/{fig_name}")
            continue
        if fig_path.suffix.lower() == ".pdf" and not fig_path.read_bytes().startswith(b"%PDF-"):
            errors.append(f"Figura PDF invalida (cabecalho '%PDF-' ausente): paper/{fig_name}")
            continue
        if fig_name not in seen_figs:
            seen_figs.add(fig_name)
            figure_paths.append(fig_path)

    # (e) Exact 1:1 numerical reconciliation of generated_metrics.tex and relatorio_tecnico_ptbr.md
    eval_data: dict[str, Any] = json.loads(_EVAL_JSON_PATH.read_text(encoding="utf-8"))
    contract_data: dict[str, Any] = json.loads(_CONTRACT_JSON_PATH.read_text(encoding="utf-8"))
    expected_specs = build_metrics_specs(eval_data, contract_data)
    expected_map: dict[str, str] = {s.name: s.value for s in expected_specs}

    reconciled_count = 0
    for name, expected_val in expected_map.items():
        actual_val = defined_macros.get(name)
        if actual_val is None:
            errors.append(f"Reconciliacao 1:1 falhou: macro '\\{name}' ausente em generated_metrics.tex.")
        elif actual_val != expected_val:
            errors.append(
                f"Reconciliacao 1:1 falhou em '\\{name}': esperado '{expected_val}', obtido '{actual_val}'."
            )
        else:
            reconciled_count += 1

    for extra_name in sorted(set(defined_macros.keys()) - set(expected_map.keys())):
        errors.append(
            f"Reconciliacao 1:1 falhou: macro obsoleta '\\{extra_name}' presente em generated_metrics.tex."
        )

    expected_relatorio = render_relatorio_tecnico_ptbr(eval_data, contract_data)
    relatorio_ok = relatorio_raw == expected_relatorio
    if not relatorio_ok:
        errors.append(
            "Reconciliacao 1:1 falhou: paper/relatorio_tecnico_ptbr.md diverge da geracao deterministica atual."
        )

    # Validate artifacts/arxiv_submit_fields.txt (1:1 sync, <= 1920 chars Abstract, zero \FThree macros)
    arxiv_fields_ok = False
    arxiv_abstract_chars = 0
    if "\\FThree" in arxiv_fields_raw:
        errors.append(
            "artifacts/arxiv_submit_fields.txt contem comando '\\FThree' nao expandido."
        )
    try:
        expected_fields_text, _ = render_arxiv_submit_fields(main_raw, expected_specs)
        actual_abstract = extract_arxiv_submit_abstract(arxiv_fields_raw)
        arxiv_abstract_chars = len(actual_abstract)
        if arxiv_abstract_chars == 0:
            errors.append("Abstract vazio em artifacts/arxiv_submit_fields.txt.")
        elif arxiv_abstract_chars > _ARXIV_ABSTRACT_MAX_CHARS:
            errors.append(
                f"Abstract em artifacts/arxiv_submit_fields.txt excede limite do arXiv "
                f"({arxiv_abstract_chars} > {_ARXIV_ABSTRACT_MAX_CHARS} chars)."
            )
        if arxiv_fields_raw != expected_fields_text:
            errors.append(
                "Reconciliacao 1:1 falhou: artifacts/arxiv_submit_fields.txt diverge da geracao deterministica atual."
            )
        elif (
            "\\FThree" not in arxiv_fields_raw
            and 0 < arxiv_abstract_chars <= _ARXIV_ABSTRACT_MAX_CHARS
        ):
            arxiv_fields_ok = True
    except (KeyError, ValueError) as exc:
        errors.append(f"Validacao de artifacts/arxiv_submit_fields.txt falhou: {exc}")

    # (f) Package deterministic arXiv submission tarball (compilable TeX/BBL + vector PDF figures at root)
    tarball_bytes = 0
    tarball_members: tuple[str, ...] = ()
    if not errors:
        tarball_bytes, tarball_members = _package_arxiv_tarball(
            source_files=(
                _MAIN_TEX_PATH,
                _BBL_PATH,
                _METRICS_TEX_PATH,
                _TABLES_TEX_PATH,
                *figure_paths,
            ),
            output_tarball=_ARXIV_TARBALL_PATH,
        )

    return VerificationSummary(
        tex_files_checked=len(tex_items),
        macros_defined=len(defined_macros),
        macros_invoked_unique=len(all_invoked),
        citations_verified_unique=len(cited_keys),
        bbl_entries_verified=len(bbl_keys),
        labels_defined=len(defined_labels),
        refs_verified_unique=len(ref_keys),
        reconciled_metrics=reconciled_count,
        relatorio_ptbr_reconciled=relatorio_ok,
        arxiv_submit_fields_reconciled=arxiv_fields_ok,
        arxiv_abstract_chars=arxiv_abstract_chars,
        tarball_bytes=tarball_bytes,
        tarball_members=tarball_members,
        errors=tuple(errors),
    )


def main() -> int:
    """CLI entrypoint for LaTeX/.bbl/PT-BR verification, 1:1 JSON reconciliation, and arXiv packaging."""
    summary = verify_and_package_paper()
    print(
        f"LATEX VERIFICATION & RECONCILIATION SUMMARY: "
        f"tex_and_bbl_files={summary.tex_files_checked} | "
        f"macros_reconciled={summary.reconciled_metrics}/{summary.macros_defined} | "
        f"macros_invoked={summary.macros_invoked_unique} | "
        f"citations_vs_bbl={summary.citations_verified_unique}/{summary.bbl_entries_verified} | "
        f"refs_verified={summary.refs_verified_unique}/{summary.labels_defined} | "
        f"relatorio_ptbr={'SYNC_1:1' if summary.relatorio_ptbr_reconciled else 'STALE'} | "
        f"arxiv_submit_fields={'SYNC_1:1' if summary.arxiv_submit_fields_reconciled else 'STALE'} "
        f"(abstract={summary.arxiv_abstract_chars}/{_ARXIV_ABSTRACT_MAX_CHARS}) | "
        f"arxiv_tarball_bytes={summary.tarball_bytes:,d} | "
        f"status={'PASS (0 erros)' if summary.passed else 'FAIL'}"
    )
    if not summary.passed:
        for err in summary.errors:
            print(f"  [LATEX/RECONCILE ERROR] {err}")
        return 1
    print(
        f"Pacote arXiv pronto para upload: {_ARXIV_TARBALL_PATH.relative_to(_REPO_ROOT).as_posix()} "
        f"({list(summary.tarball_members)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
