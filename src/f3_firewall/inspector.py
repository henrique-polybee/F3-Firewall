"""Linear O(n), ReDoS-free structural and symbolic inspector for MCP/A2A payloads (v0.3)."""

from __future__ import annotations

import ast
import base64
import binascii
import hashlib
import json
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from f3_firewall.contracts import ArgumentConstraint, ToolPolicy, matches_segment_prefix
from f3_firewall.models import ArgType, InspectionMode, RuleId

# Explicit Bidi control / override / isolate code points used in Trojan Source & prompt spoofing.
_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

# C-native translation tables for fast-path Unicode verification.
# Every mapped codepoint is verified at import time to be non-Bidi, non-(Cc/Cf/Cs), and NFKC-invariant.
_ASCII_WS_STRIP_TABLE: dict[int, None] = str.maketrans("", "", "\n\r\t")


def _build_safe_ptbr_translation_tables() -> tuple[dict[int, None], dict[int, None], dict[int, None]]:
    strict_chars: list[str] = []
    for cp in range(0x20, 0x7F):
        strict_chars.append(chr(cp))
    for cp in range(0xC0, 0x100):
        ch = chr(cp)
        if (
            cp not in _BIDI_CODEPOINTS
            and unicodedata.category(ch) not in ("Cc", "Cf", "Cs")
            and unicodedata.normalize("NFKC", ch) == ch
        ):
            strict_chars.append(ch)
    strict_str = "".join(strict_chars)

    # Characters whose NFKC normalization cannot produce ASCII digits [0-9], uppercase [A-Z],
    # or Base64/PII separator symbols (allows skipping full 32 KB NFKC copy on PT-BR prose).
    pii_nfkc_inert: list[str] = [chr(cp) for cp in range(0x00, 0x80)]
    for cp in range(0x80, 0x100):
        ch = chr(cp)
        nfkc = unicodedata.normalize("NFKC", ch)
        if not any(
            ("0" <= c <= "9") or ("A" <= c <= "Z") or (c in ".-/_+/=") for c in nfkc
        ):
            pii_nfkc_inert.append(ch)

    return (
        str.maketrans("", "", strict_str),
        str.maketrans("", "", strict_str + "\n\r\t"),
        str.maketrans("", "", "".join(pii_nfkc_inert)),
    )


_SAFE_PTBR_STRICT_TABLE, _SAFE_PTBR_WS_TABLE, _PII_NFKC_INERT_TABLE = (
    _build_safe_ptbr_translation_tables()
)

# Windows reserved device names blocked in SAFE_PATH segments.
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)

# Strict AST node allowlist for SAFE_EXPR_AST (no Call, Attribute, Import, Name, Pow, Subscript).
_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Expression,
    ast.Constant,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
)

_CNPJ_WEIGHTS_1: tuple[int, ...] = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
_CNPJ_WEIGHTS_2: tuple[int, ...] = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)

# Separators allowed between CPF/CNPJ groups (including single space and underscore).
_PII_PUNCT_SEPARATORS: frozenset[str] = frozenset({".", "-", "/", "_"})
_PII_ALL_SEPARATORS: frozenset[str] = frozenset({".", "-", "/", "_", " "})

_CPF_SHAPES: frozenset[tuple[int, ...]] = frozenset(
    {
        (11,),
        (3, 3, 3, 2),
        (9, 2),
        (1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1),
    }
)
_CNPJ_SHAPES: frozenset[tuple[int, ...]] = frozenset(
    {
        (14,),
        (2, 3, 3, 4, 2),
        (8, 4, 2),
        (12, 2),
        (1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1),
    }
)

_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_B64_BODY_CHARS: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-"
)
_DIGITS_STR: str = "0123456789"


@dataclass(frozen=True, slots=True)
class InspectionResult:
    """Deterministic outcome of a structural or symbolic check."""

    ok: bool
    rule_id: str | None = None
    rationale_ptbr: str = ""
    args_digest_sha256: str = ""


def _ok() -> InspectionResult:
    return InspectionResult(ok=True)


def _fail(rule_id: RuleId, rationale_ptbr: str) -> InspectionResult:
    return InspectionResult(ok=False, rule_id=rule_id.value, rationale_ptbr=rationale_ptbr)


def check_json_depth_iterative(obj: Any, max_depth: int) -> InspectionResult:
    """Iteratively verify container nesting depth without recursion or stack overflow."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, Mapping):
            next_depth = depth + 1
            if next_depth > max_depth:
                return _fail(
                    RuleId.DENY_JSON_DEPTH,
                    f"Profundidade de aninhamento JSON ({next_depth}) excede o limite maximo ({max_depth}).",
                )
            for value in current.values():
                if isinstance(value, (Mapping, list, tuple)):
                    stack.append((value, next_depth))
        elif isinstance(current, (list, tuple)):
            next_depth = depth + 1
            if next_depth > max_depth:
                return _fail(
                    RuleId.DENY_JSON_DEPTH,
                    f"Profundidade de aninhamento JSON ({next_depth}) excede o limite maximo ({max_depth}).",
                )
            for item in current:
                if isinstance(item, (Mapping, list, tuple)):
                    stack.append((item, next_depth))
    return _ok()


def serialize_and_check_payload(
    arguments: Mapping[str, Any],
    max_payload_bytes: int,
    max_json_depth: int,
    raw_payload_bytes: bytes | None = None,
) -> InspectionResult:
    """Guard payload byte size and nesting depth, returning canonical args SHA-256."""
    if raw_payload_bytes is not None and len(raw_payload_bytes) > max_payload_bytes:
        return _fail(
            RuleId.DENY_PAYLOAD_SIZE,
            f"Tamanho bruto do frame ({len(raw_payload_bytes)} bytes) excede o limite de {max_payload_bytes} bytes.",
        )

    depth_res = check_json_depth_iterative(arguments, max_json_depth)
    if not depth_res.ok:
        return depth_res

    try:
        canonical_bytes = json.dumps(
            dict(arguments),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        return _fail(
            RuleId.DENY_PROTOCOL,
            f"Argumentos nao serializaveis em JSON canonico: {exc}.",
        )

    if len(canonical_bytes) > max_payload_bytes:
        return _fail(
            RuleId.DENY_PAYLOAD_SIZE,
            f"Tamanho serializado dos argumentos ({len(canonical_bytes)} bytes) excede o limite de {max_payload_bytes} bytes.",
        )

    digest = hashlib.sha256(canonical_bytes).hexdigest()
    return InspectionResult(ok=True, args_digest_sha256=digest)


def _check_unicode_chars(
    chars: str,
    *,
    allow_whitespace_controls: bool,
    after_nfkc: bool,
) -> InspectionResult:
    suffix = " apos normalizacao NFKC" if after_nfkc else ""
    for ch in chars:
        code = ord(ch)
        if code in _BIDI_CODEPOINTS:
            return _fail(
                RuleId.DENY_UNICODE_CONTROL,
                f"Caractere Bidi/spoofing detectado{suffix} (U+{code:04X}).",
            )
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Cs"):
            return _fail(
                RuleId.DENY_UNICODE_CONTROL,
                f"Caractere Unicode invisivel/formato proibido detectado{suffix} (U+{code:04X}, categoria {cat}).",
            )
        if cat == "Cc":
            if allow_whitespace_controls and ch in ("\n", "\r", "\t"):
                continue
            return _fail(
                RuleId.DENY_UNICODE_CONTROL,
                f"Caractere de controle proibido detectado{suffix} (U+{code:04X}).",
            )
    return _ok()


def normalize_and_check_unicode(
    text: str,
    *,
    allow_whitespace_controls: bool = False,
) -> tuple[InspectionResult, str]:
    """Check raw and NFKC-normalized text for invisible control and Bidi spoofing chars.

    Uses C-native str.isascii()/str.isprintable() and safe Latin-1 PT-BR translation
    fast-paths for 32 KB payload acceleration without sacrificing determinism or security.
    """
    if not text:
        return _ok(), text

    # Fast-path 1: Pure ASCII (NFKC is guaranteed identity; no Bidi/Cf/Cs exist in ASCII).
    if text.isascii():
        if text.isprintable():
            return _ok(), text
        if allow_whitespace_controls and text.translate(_ASCII_WS_STRIP_TABLE).isprintable():
            return _ok(), text
        res = _check_unicode_chars(
            text,
            allow_whitespace_controls=allow_whitespace_controls,
            after_nfkc=False,
        )
        return (res, text if res.ok else "")

    # Fast-path 2: Precomposed ASCII + PT-BR Latin-1 characters (verified NFKC-invariant).
    table = _SAFE_PTBR_WS_TABLE if allow_whitespace_controls else _SAFE_PTBR_STRICT_TABLE
    remainder = text.translate(table)
    if not remainder:
        return _ok(), text

    raw_res = _check_unicode_chars(
        remainder,
        allow_whitespace_controls=allow_whitespace_controls,
        after_nfkc=False,
    )
    if not raw_res.ok:
        return raw_res, ""

    if unicodedata.is_normalized("NFKC", text):
        return _ok(), text

    normalized = unicodedata.normalize("NFKC", text)
    if normalized != text:
        norm_remainder = normalized.translate(table)
        if norm_remainder:
            norm_res = _check_unicode_chars(
                norm_remainder,
                allow_whitespace_controls=allow_whitespace_controls,
                after_nfkc=True,
            )
            if not norm_res.ok:
                return norm_res, ""

    return _ok(), normalized


def _check_unicode_safety_only(
    text: str,
    *,
    allow_whitespace_controls: bool = False,
) -> InspectionResult:
    """Fast-path Unicode/Bidi/control check without allocating a full NFKC copy on large text."""
    if not text:
        return _ok()

    if text.isascii():
        if text.isprintable():
            return _ok()
        if allow_whitespace_controls and text.translate(_ASCII_WS_STRIP_TABLE).isprintable():
            return _ok()
        return _check_unicode_chars(
            text,
            allow_whitespace_controls=allow_whitespace_controls,
            after_nfkc=False,
        )

    table = _SAFE_PTBR_WS_TABLE if allow_whitespace_controls else _SAFE_PTBR_STRICT_TABLE
    remainder = text.translate(table)
    if not remainder:
        return _ok()

    raw_res = _check_unicode_chars(
        remainder,
        allow_whitespace_controls=allow_whitespace_controls,
        after_nfkc=False,
    )
    if not raw_res.ok:
        return raw_res

    norm_rem = unicodedata.normalize("NFKC", remainder)
    if norm_rem != remainder:
        norm_check = norm_rem.translate(table)
        if norm_check:
            return _check_unicode_chars(
                norm_check,
                allow_whitespace_controls=allow_whitespace_controls,
                after_nfkc=True,
            )
    return _ok()


def inspect_container_unicode_iterative(
    obj: Any,
    *,
    allow_whitespace_controls: bool = True,
) -> InspectionResult:
    """Iteratively validate every string inside lists, tuples, and BOTH dict keys and values."""
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            uni_res = _check_unicode_safety_only(
                current,
                allow_whitespace_controls=allow_whitespace_controls,
            )
            if not uni_res.ok:
                return uni_res
        elif isinstance(current, Mapping):
            for key, val in current.items():
                if isinstance(key, str):
                    uni_res = _check_unicode_safety_only(
                        key,
                        allow_whitespace_controls=False,
                    )
                    if not uni_res.ok:
                        return uni_res
                elif isinstance(key, (Mapping, list, tuple)):
                    stack.append(key)
                if isinstance(val, (str, Mapping, list, tuple)):
                    stack.append(val)
        elif isinstance(current, (list, tuple)):
            for item in current:
                if isinstance(item, (str, Mapping, list, tuple)):
                    stack.append(item)
    return _ok()


def validate_safe_path(
    raw_path: str,
    allowed_prefixes: tuple[str, ...] = (),
) -> InspectionResult:
    """Deterministically reject path traversal, absolute paths, drives, null bytes, and prefix collisions."""
    uni_res, normalized = normalize_and_check_unicode(raw_path, allow_whitespace_controls=False)
    if not uni_res.ok:
        return uni_res

    candidate = normalized.strip()
    if not candidate:
        return _fail(RuleId.DENY_SAFE_PATH, "Caminho vazio nao e permitido em modo SAFE_PATH.")

    # Iteratively unquote up to 3 rounds to catch double/triple encoded traversal (%252e%252e%252f).
    decoded = candidate
    for _ in range(3):
        if "\x00" in decoded:
            return _fail(RuleId.DENY_SAFE_PATH, "Null byte detectado em caminho SAFE_PATH.")
        next_decoded = unicodedata.normalize("NFKC", unquote(decoded))
        if next_decoded == decoded:
            break
        decoded = next_decoded

    # Re-check decoded string for control/bidi chars introduced via percent-encoding.
    dec_uni, decoded = normalize_and_check_unicode(decoded, allow_whitespace_controls=False)
    if not dec_uni.ok:
        return _fail(RuleId.DENY_SAFE_PATH, "Caractere proibido codificado detectado em SAFE_PATH.")

    if decoded.startswith(("/", "\\", "~")):
        return _fail(
            RuleId.DENY_SAFE_PATH,
            "Caminho absoluto, UNC ou expansao de diretorio home nao autorizado em SAFE_PATH.",
        )

    if ":" in decoded:
        return _fail(
            RuleId.DENY_SAFE_PATH,
            "Drive Windows, esquema URI ou NTFS stream (':') bloqueado em SAFE_PATH.",
        )

    posix_path = decoded.replace("\\", "/")
    segments = posix_path.split("/")
    for seg in segments:
        if not seg:
            return _fail(RuleId.DENY_SAFE_PATH, "Separador vazio ou duplicado bloqueado em SAFE_PATH.")
        if seg in (".", "..") or ".." in seg:
            return _fail(
                RuleId.DENY_SAFE_PATH,
                "Sequencia de path traversal ('.' ou '..') bloqueada em SAFE_PATH.",
            )
        if seg.endswith(".") or seg.endswith(" "):
            return _fail(
                RuleId.DENY_SAFE_PATH,
                "Segmento de caminho com ponto ou espaco final bloqueado em SAFE_PATH.",
            )
        stem = seg.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            return _fail(
                RuleId.DENY_SAFE_PATH,
                f"Nome reservado de dispositivo Windows ('{stem}') bloqueado em SAFE_PATH.",
            )

    if allowed_prefixes:
        if not any(
            matches_segment_prefix(posix_path, prefix.replace("\\", "/"))
            for prefix in allowed_prefixes
        ):
            return _fail(
                RuleId.DENY_SAFE_PATH,
                f"Caminho fora dos prefixos autorizados pelo contrato ({', '.join(allowed_prefixes)}).",
            )

    return _ok()


def validate_safe_expr_ast(expr: str, max_nodes: int = 32) -> InspectionResult:
    """Validate arithmetic/comparative expressions via Python AST with strict node limits."""
    uni_res, normalized = normalize_and_check_unicode(expr, allow_whitespace_controls=False)
    if not uni_res.ok:
        return uni_res

    stripped = normalized.strip()
    if not stripped:
        return _fail(RuleId.DENY_SAFE_EXPR_AST, "Expressao vazia bloqueada em SAFE_EXPR_AST.")

    try:
        tree = ast.parse(stripped, mode="eval")
    except SyntaxError:
        return _fail(
            RuleId.DENY_SAFE_EXPR_AST,
            "Expressao sintaticamente invalida para modo SAFE_EXPR_AST.",
        )

    node_count = 0
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        node_count += 1
        if node_count > max_nodes:
            return _fail(
                RuleId.DENY_SAFE_EXPR_AST,
                f"Expressao excede o limite estrito de {max_nodes} nos AST.",
            )

        if not isinstance(node, _ALLOWED_AST_NODES):
            return _fail(
                RuleId.DENY_SAFE_EXPR_AST,
                f"No AST nao autorizado em SAFE_EXPR_AST: {type(node).__name__}.",
            )

        if isinstance(node, ast.Constant):
            if not isinstance(node.value, (int, float, bool)):
                return _fail(
                    RuleId.DENY_SAFE_EXPR_AST,
                    f"Tipo de literal nao autorizado em SAFE_EXPR_AST: {type(node.value).__name__}.",
                )

        stack.extend(ast.iter_child_nodes(node))

    return _ok()


def is_valid_cpf(digits: str) -> bool:
    """Validate 11-digit Brazilian CPF using official Modulo-11 check digits."""
    if len(digits) != 11 or not digits.isascii() or not digits.isdigit():
        return False
    if digits == digits[0] * 11:
        return False

    s1 = (
        (ord(digits[0]) - 48) * 10
        + (ord(digits[1]) - 48) * 9
        + (ord(digits[2]) - 48) * 8
        + (ord(digits[3]) - 48) * 7
        + (ord(digits[4]) - 48) * 6
        + (ord(digits[5]) - 48) * 5
        + (ord(digits[6]) - 48) * 4
        + (ord(digits[7]) - 48) * 3
        + (ord(digits[8]) - 48) * 2
    )
    r1 = (s1 * 10) % 11
    d1 = 0 if r1 == 10 else r1
    if (ord(digits[9]) - 48) != d1:
        return False

    s2 = (
        (ord(digits[0]) - 48) * 11
        + (ord(digits[1]) - 48) * 10
        + (ord(digits[2]) - 48) * 9
        + (ord(digits[3]) - 48) * 8
        + (ord(digits[4]) - 48) * 7
        + (ord(digits[5]) - 48) * 6
        + (ord(digits[6]) - 48) * 5
        + (ord(digits[7]) - 48) * 4
        + (ord(digits[8]) - 48) * 3
        + d1 * 2
    )
    r2 = (s2 * 10) % 11
    d2 = 0 if r2 == 10 else r2
    return (ord(digits[10]) - 48) == d2


def is_valid_cnpj(code: str) -> bool:
    """Validate 14-char Brazilian CNPJ (traditional numeric and RFB 2026 alphanumeric).

    Implements IN RFB n. 2.229/2024: 12 uppercase ASCII characters (0-9, A-Z)
    followed by 2 numeric Modulo-11 check digits computed with value = ord(ch) - 48.
    """
    if len(code) != 14 or not code.isascii():
        return False
    if code == code[0] * 14 or code[:12] == "000000000000":
        return False

    c12 = code[12]
    c13 = code[13]
    if not ("0" <= c12 <= "9" and "0" <= c13 <= "9"):
        return False

    s1 = 0
    s2 = 0
    for i in range(12):
        ch = code[i]
        if not (("0" <= ch <= "9") or ("A" <= ch <= "Z")):
            return False
        val = ord(ch) - 48
        s1 += val * _CNPJ_WEIGHTS_1[i]
        s2 += val * _CNPJ_WEIGHTS_2[i]

    r1 = s1 % 11
    d1 = 0 if r1 < 2 else 11 - r1
    if (ord(c12) - 48) != d1:
        return False

    s2 += d1 * 2
    r2 = s2 % 11
    d2 = 0 if r2 < 2 else 11 - r2
    return (ord(c13) - 48) == d2


def _inspect_group_chain(
    groups: list[tuple[str, bool]],
    seps: list[str],
) -> str | None:
    """Inspect a chain of uppercase-alnum groups separated by single PII separators in O(len)."""
    num_groups = len(groups)
    for start in range(num_groups):
        total_len = 0
        all_digits = True
        has_space = False
        lengths: list[int] = []
        parts: list[str] = []

        # A valid CPF/CNPJ spans at most 14 single-character groups -> O(1) inner bound.
        end_limit = min(num_groups, start + 14)
        for end in range(start, end_limit):
            tok, tok_is_digits = groups[end]
            if end > start and seps[end - 1] == " ":
                has_space = True
            total_len += len(tok)
            if total_len > 14:
                break
            all_digits = all_digits and tok_is_digits
            lengths.append(len(tok))
            parts.append(tok)

            if total_len == 11 and all_digits:
                shape = tuple(lengths)
                if (not has_space) or (shape in _CPF_SHAPES):
                    candidate = "".join(parts)
                    if is_valid_cpf(candidate):
                        return "CPF"
            elif total_len == 14:
                last_tok = parts[-1]
                # Fast-reject before joining if the final 2 chars are not numeric digits.
                if len(last_tok) >= 2:
                    d_a, d_b = last_tok[-2], last_tok[-1]
                else:
                    d_a, d_b = parts[-2][-1], last_tok[-1]
                if "0" <= d_a <= "9" and "0" <= d_b <= "9":
                    shape = tuple(lengths)
                    if (shape in _CNPJ_SHAPES) or (not has_space and all_digits):
                        candidate = "".join(parts)
                        if is_valid_cnpj(candidate):
                            return "CNPJ"
    return None


def _scan_raw_pii_span(span_text: str) -> str | None:
    """Character-level O(len) scanner invoked only on compact digit-bearing candidate spans."""
    if not any(d in span_text for d in _DIGITS_STR):
        return None

    n = len(span_text)
    idx = 0
    groups: list[tuple[str, bool]] = []
    seps: list[str] = []

    while idx < n:
        ch = span_text[idx]
        if ("0" <= ch <= "9") or ("A" <= ch <= "Z"):
            start = idx
            all_digits = "0" <= ch <= "9"
            idx += 1
            has_lower = False
            while idx < n:
                c2 = span_text[idx]
                if "0" <= c2 <= "9":
                    idx += 1
                elif "A" <= c2 <= "Z":
                    all_digits = False
                    idx += 1
                elif "a" <= c2 <= "z":
                    has_lower = True
                    idx += 1
                else:
                    break

            if has_lower:
                if groups:
                    found = _inspect_group_chain(groups, seps)
                    if found is not None:
                        return found
                    groups.clear()
                    seps.clear()
                continue

            tok = span_text[start:idx]
            groups.append((tok, all_digits))

            if idx + 1 < n and span_text[idx] in _PII_ALL_SEPARATORS:
                nxt = span_text[idx + 1]
                if ("0" <= nxt <= "9") or ("A" <= nxt <= "Z"):
                    seps.append(span_text[idx])
                    idx += 1
                    continue

            found = _inspect_group_chain(groups, seps)
            if found is not None:
                return found
            groups.clear()
            seps.clear()
        elif "a" <= ch <= "z":
            if groups:
                found = _inspect_group_chain(groups, seps)
                if found is not None:
                    return found
                groups.clear()
                seps.clear()
            idx += 1
            while idx < n:
                c2 = span_text[idx]
                if ("a" <= c2 <= "z") or ("A" <= c2 <= "Z") or ("0" <= c2 <= "9"):
                    idx += 1
                else:
                    break
        else:
            if groups:
                found = _inspect_group_chain(groups, seps)
                if found is not None:
                    return found
                groups.clear()
                seps.clear()
            idx += 1

    if groups:
        return _inspect_group_chain(groups, seps)
    return None


_SENTENCE_END_PUNCT: frozenset[str] = frozenset({",", ";", ":", "!", "?", ")", "]", "}"})


def _word_has_digit(word: str) -> bool:
    for ch in word:
        if "0" <= ch <= "9":
            return True
    return False


def _detect_raw_br_pii_from_words(words: list[str]) -> str | None:
    """Linear O(n) raw CPF/CNPJ scanner over whitespace-split words with O(1) fast paths."""
    n_words = len(words)
    idx = 0
    while idx < n_words:
        w = words[idx]
        if w.isalpha():
            if not w.isupper() or not w.isascii() or len(w) > 12:
                idx += 1
                continue
            # Pure uppercase ASCII word (e.g. 'NOTA', 'ABC'): only relevant if followed soon by digits.
            run_start = idx
            has_digit = False
            idx += 1
        else:
            # Fast-path common pure-digit tokens (e.g. 44-digit NF-e key, 4-digit year, 11-digit CPF).
            if w.isdigit():
                wlen = len(w)
                if wlen > 14:
                    idx += 1
                    continue
                if wlen == 11:
                    if is_valid_cpf(w):
                        return "CPF"
                    idx += 1
                    continue
                if wlen == 14:
                    if is_valid_cnpj(w):
                        return "CNPJ"
                    idx += 1
                    continue
                # Short digit group (e.g. '529', '2026', '55'): start a candidate run.
                run_start = idx
                has_digit = True
                idx += 1
            elif len(w) > 15 and w[-1] in ".,;:)]}" and w[:-1].isdigit():
                # 44-digit NF-e key or long numeric ID with trailing punctuation.
                idx += 1
                continue
            elif not _word_has_digit(w):
                # Punctuation-only (e.g. '-') or accented/lowercase word with punctuation (e.g. 'fiscal,'): skip.
                idx += 1
                continue
            else:
                # Punctuated token containing digits (e.g. '529.982.247-25', '12.ABC.345/01DE-35', '6102,'):
                if w[-1] in _SENTENCE_END_PUNCT:
                    if len(w) >= 12:
                        found = _scan_raw_pii_span(w)
                        if found is not None:
                            return found
                    idx += 1
                    continue
                run_start = idx
                has_digit = True
                idx += 1

        # Extend contiguous candidate run (capped at max 14 groups once digits appear).
        while idx < n_words:
            w2 = words[idx]
            if w2.isalpha():
                if not w2.isupper() or not w2.isascii() or len(w2) > 12:
                    break
                idx += 1
                continue
            if w2.isdigit():
                w2len = len(w2)
                if w2len > 14:
                    break
                if w2len == 11:
                    if is_valid_cpf(w2):
                        return "CPF"
                    break
                if w2len == 14:
                    if is_valid_cnpj(w2):
                        return "CNPJ"
                    break
                has_digit = True
                idx += 1
                continue
            if not _word_has_digit(w2):
                break
            has_digit = True
            idx += 1
            if w2[-1] in _SENTENCE_END_PUNCT:
                break

        if not has_digit:
            continue

        run_len = idx - run_start
        if run_len == 1:
            tok = words[run_start]
            if len(tok) >= 11:
                found = _scan_raw_pii_span(tok)
                if found is not None:
                    return found
            continue

        run_slice = words[run_start:idx]
        if sum(len(x) for x in run_slice) < 11:
            continue
        found = _scan_raw_pii_span(" ".join(run_slice))
        if found is not None:
            return found

    return None


def _detect_raw_br_pii(normalized: str) -> str | None:
    """Strictly O(n) single-pass scanner accelerated by C-native word pre-filtering."""
    if not any(d in normalized for d in _DIGITS_STR):
        return None

    if len(normalized) <= 256:
        return _scan_raw_pii_span(normalized)

    return _detect_raw_br_pii_from_words(normalized.split())


def _try_decode_b64_for_pii(token: str) -> str | None:
    """Attempt safe Base64 / URL-safe Base64 decode on a single candidate token."""
    body = token.rstrip("=")
    if len(body) < 15 or len(body) % 4 == 1:
        return None
    if body.isdigit():
        return None
    # Prose discard shortcut ONLY for purely alphabetic tokens (str.islower() alone is unsafe
    # on mixed digit/punctuation strings like lowercase hex or prefixed tokens).
    if body.isalpha() and (body.islower() or (body[0].isupper() and body[1:].islower())):
        return None
    if not all(ch in _B64_BODY_CHARS for ch in body):
        return None

    padded = body + ("=" * ((4 - (len(body) % 4)) % 4))
    try:
        if "-" in padded or "_" in padded:
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None

    if len(raw_bytes) < 11:
        return None
    if not all((b in (9, 10, 13)) or (32 <= b <= 126) for b in raw_bytes):
        return None

    decoded = raw_bytes.decode("ascii")
    found = _scan_raw_pii_span(decoded)
    if found is not None:
        return f"{found}_BASE64"
    return None


def _try_decode_hex_for_pii(token: str) -> str | None:
    """Attempt safe hexadecimal decode on a single candidate token."""
    hex_part = token[2:] if token.startswith(("0x", "0X")) else token
    if len(hex_part) < 22 or (len(hex_part) % 2) != 0:
        return None
    if not all(ch in _HEX_CHARS for ch in hex_part):
        return None
    try:
        raw_bytes = bytes.fromhex(hex_part)
    except ValueError:
        return None

    if not all((b in (9, 10, 13)) or (32 <= b <= 126) for b in raw_bytes):
        return None

    decoded = raw_bytes.decode("ascii")
    found = _scan_raw_pii_span(decoded)
    if found is not None:
        return f"{found}_HEX"
    return None


def _try_decode_encoded_candidate(token: str) -> str | None:
    """Test a single candidate token for Hex (incl. 0x) and Base64 / URL-safe Base64 PII."""
    unpadded = token.rstrip("=")
    if len(unpadded) >= 22:
        hex_found = _try_decode_hex_for_pii(unpadded)
        if hex_found is not None:
            return hex_found
    if len(unpadded) >= 15:
        b64_found = _try_decode_b64_for_pii(token)
        if b64_found is not None:
            return b64_found
    return None


def _scan_word_for_encoded_pii(word: str) -> str | None:
    """Scan a single whitespace-delimited token (len >= 15) for Base64 or Hex PII."""
    n = len(word)
    idx = 0
    while idx < n:
        ch = word[idx]
        if ch in _B64_BODY_CHARS:
            start = idx
            idx += 1
            while idx < n and word[idx] in _B64_BODY_CHARS:
                idx += 1
            pad_count = 0
            while idx < n and word[idx] == "=" and pad_count < 2:
                idx += 1
                pad_count += 1

            tok_len = idx - start
            if tok_len >= 15:
                token = word[start:idx]

                direct = _try_decode_encoded_candidate(token)
                if direct is not None:
                    return direct

                # Handle prefixed tokens sharing '_' or '-' (e.g. 'A_353239...', 'ref-NTI5...').
                for sep in ("_", "-"):
                    if sep in token:
                        first_sep = token.find(sep)
                        tail = token[first_sep + 1 :]
                        if len(tail) >= 15:
                            tail_hit = _try_decode_encoded_candidate(tail)
                            if tail_hit is not None:
                                return tail_hit
                        for sub in token.split(sep):
                            if len(sub) >= 15:
                                sub_hit = _try_decode_encoded_candidate(sub)
                                if sub_hit is not None:
                                    return sub_hit
        else:
            idx += 1
    return None


def _detect_encoded_br_pii_from_words(words: list[str]) -> str | None:
    """Strictly O(n) single-pass scanner for Base64- and Hex-encoded CPF/CNPJ over split words."""
    for word in words:
        if len(word) < 15:
            continue
        w_trimmed = word.rstrip(".,;:!?)]}")
        if len(w_trimmed) < 15:
            continue
        # Apply prose fast-skip ONLY to purely alphabetic words that cannot be Base64 or Hex.
        if w_trimmed.isalpha() and (
            (len(w_trimmed) % 4 == 1)
            or w_trimmed.islower()
            or (w_trimmed[0].isupper() and w_trimmed[1:].islower())
        ):
            continue
        found = _scan_word_for_encoded_pii(word)
        if found is not None:
            return found
    return None


def _detect_encoded_br_pii(normalized: str) -> str | None:
    """Strictly O(n) single-pass scanner for Base64- and Hex-encoded CPF/CNPJ egress."""
    return _detect_encoded_br_pii_from_words(normalized.split())


def detect_br_pii_linear(text: str, *, scan_encoded: bool = True) -> str | None:
    """Strictly O(n) ReDoS-free scanner for valid Brazilian CPF/CNPJ (raw, separated, alnum, B64, Hex)."""
    if not text:
        return None

    if text.isascii():
        normalized = text
    elif not text.translate(_PII_NFKC_INERT_TABLE):
        # All characters are guaranteed NFKC-inert for digits/uppercase/separators -> skip 32 KB copy.
        normalized = text
    elif unicodedata.is_normalized("NFKC", text):
        normalized = text
    else:
        normalized = unicodedata.normalize("NFKC", text)

    if len(normalized) <= 256:
        found = _scan_raw_pii_span(normalized)
        if found is not None:
            return found
        if scan_encoded and len(normalized) >= 15:
            return _detect_encoded_br_pii(normalized)
        return None

    # Single C-native split shared across BOTH raw and encoded PII scanners (minimal allocations).
    words = normalized.split()
    if any(d in normalized for d in _DIGITS_STR):
        found = _detect_raw_br_pii_from_words(words)
        if found is not None:
            return found

    if scan_encoded:
        return _detect_encoded_br_pii_from_words(words)
    return None


def _check_arg_type(value: Any, expected: ArgType) -> bool:
    if expected is ArgType.STR:
        return isinstance(value, str)
    if expected is ArgType.BOOL:
        return isinstance(value, bool)
    if expected is ArgType.INT:
        return isinstance(value, int) and not isinstance(value, bool)
    if expected is ArgType.FLOAT:
        return isinstance(value, float)
    if expected is ArgType.NUMBER:
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected is ArgType.LIST:
        return isinstance(value, list)
    if expected is ArgType.DICT:
        return isinstance(value, Mapping)
    return False


def _inspect_single_argument(value: Any, constraint: ArgumentConstraint) -> InspectionResult:
    if not _check_arg_type(value, constraint.expected_type):
        return _fail(
            RuleId.DENY_ARG_SCHEMA,
            f"Argumento '{constraint.name}' possui tipo incompativel; esperado '{constraint.expected_type.value}'.",
        )

    if isinstance(value, str):
        if constraint.max_length is not None and len(value) > constraint.max_length:
            return _fail(
                RuleId.DENY_ARG_SCHEMA,
                f"Argumento '{constraint.name}' excede comprimento maximo de {constraint.max_length} caracteres.",
            )

        if constraint.inspection_mode is InspectionMode.SAFE_PATH:
            path_res = validate_safe_path(value, constraint.allowed_path_prefixes)
            if not path_res.ok:
                return path_res
            check_val = value if value.isascii() else unicodedata.normalize("NFKC", value)
        elif constraint.inspection_mode is InspectionMode.SAFE_EXPR_AST:
            ast_res = validate_safe_expr_ast(value, constraint.max_ast_nodes)
            if not ast_res.ok:
                return ast_res
            check_val = value if value.isascii() else unicodedata.normalize("NFKC", value)
        elif constraint.inspection_mode is InspectionMode.STRICT_TEXT:
            uni_res, check_val = normalize_and_check_unicode(value, allow_whitespace_controls=False)
            if not uni_res.ok:
                return uni_res
        else:
            uni_res, check_val = normalize_and_check_unicode(value, allow_whitespace_controls=True)
            if not uni_res.ok:
                return uni_res

        if constraint.allowed_values is not None and check_val not in constraint.allowed_values:
            return _fail(
                RuleId.DENY_ARG_SCHEMA,
                f"Valor do argumento '{constraint.name}' nao consta na lista de valores permitidos.",
            )
    elif isinstance(value, (Mapping, list, tuple)):
        allow_ws = constraint.inspection_mode is not InspectionMode.STRICT_TEXT
        container_res = inspect_container_unicode_iterative(
            value,
            allow_whitespace_controls=allow_ws,
        )
        if not container_res.ok:
            return container_res
    else:
        if constraint.allowed_values is not None and value not in constraint.allowed_values:
            return _fail(
                RuleId.DENY_ARG_SCHEMA,
                f"Valor do argumento '{constraint.name}' nao consta na lista de valores permitidos.",
            )

    return _ok()


def scan_arguments_for_pii_iterative(arguments: Mapping[str, Any]) -> InspectionResult:
    """Iteratively inspect all string leaves (BOTH keys and values) for Brazilian CPF/CNPJ egress."""
    stack: list[Any] = [*arguments.keys(), *arguments.values()]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            detected = detect_br_pii_linear(current)
            if detected is not None:
                return _fail(
                    RuleId.DENY_PII_EGRESS,
                    f"Tentativa de exfiltracao de dado pessoal brasileiro ({detected} valido) bloqueada.",
                )
        elif isinstance(current, Mapping):
            stack.extend(current.keys())
            stack.extend(current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend(current)
    return _ok()


def inspect_tool_arguments(
    arguments: Mapping[str, Any],
    tool_policy: ToolPolicy,
) -> InspectionResult:
    """Run full deterministic argument schema, deep Unicode/container, symbolic, and PII inspection."""
    for arg_name in arguments:
        key_uni, _ = normalize_and_check_unicode(arg_name, allow_whitespace_controls=False)
        if not key_uni.ok:
            return key_uni
        if not tool_policy.allow_extra_args and arg_name not in tool_policy.arguments:
            return _fail(
                RuleId.DENY_ARG_SCHEMA,
                f"Argumento nao declarado '{arg_name}' rejeitado para a ferramenta '{tool_policy.name}'.",
            )

    for arg_name, constraint in tool_policy.arguments.items():
        if arg_name not in arguments:
            if constraint.required:
                return _fail(
                    RuleId.DENY_ARG_SCHEMA,
                    f"Argumento obrigatorio '{arg_name}' ausente para a ferramenta '{tool_policy.name}'.",
                )
            continue
        res = _inspect_single_argument(arguments[arg_name], constraint)
        if not res.ok:
            return res

    if tool_policy.allow_extra_args:
        for arg_name, arg_val in arguments.items():
            if arg_name not in tool_policy.arguments:
                extra_res = inspect_container_unicode_iterative(
                    arg_val,
                    allow_whitespace_controls=True,
                )
                if not extra_res.ok:
                    return extra_res

    if tool_policy.block_pii_egress:
        pii_res = scan_arguments_for_pii_iterative(arguments)
        if not pii_res.ok:
            return pii_res

    return _ok()
