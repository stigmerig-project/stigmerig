"""Built-in starter and opt-in polyglot trap pack definitions for StigmeRig."""

from __future__ import annotations

from typing import Any, Dict, Tuple


_NON_TEST_CODE_GLOBS: Tuple[str, ...] = (
    "!tests/**",
    "!**/tests/**",
    "!**/__tests__/**",
    "!**/test_*.py",
    "!**/*_test.*",
    "!**/*.test.*",
    "!**/*.spec.*",
)

OPT_IN_TRAP_PACKS: Dict[str, Tuple[Dict[str, Any], ...]] = {
    "appsec": (
        {
            "trap_id": "TRAP-APP-001",
            "domain": "appsec-hygiene",
            "title": "Subprocess Shell Execution Sink",
            "trigger_pattern": r"\bsubprocess\.[A-Za-z_]+\([^)\n]*\bshell\s*=\s*True\b",
            "forbidden_claim_or_action": "Invoking subprocess helpers with shell=True, enabling shell metacharacter injection.",
            "remediation": "Pass an argument list with shell=False to subprocess calls per bandit B602.",
            "match_mode": "line",
            "target_globs": ["**/*.py", "**/*.pyi", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "subprocess.run(cmd, " + "shell=True, check=True)",
                "negative": "subprocess.run(['ls', '-la'], shell=False, check=True)",
            },
        },
        {
            "trap_id": "TRAP-APP-002",
            "domain": "appsec-hygiene",
            "title": "Dynamic SQL Execute Sink",
            "trigger_pattern": r"""\.execute\(\s*(?:f['"]|['"][^'"\n]*['"]\s*(?:\+|%|\.format\())""",
            "forbidden_claim_or_action": "Interpolating untrusted variables into SQL execute() via f-strings, %, +, or .format().",
            "remediation": "Use parameterized SQL placeholders (?, %s) in execute() per bandit B608.",
            "match_mode": "line",
            "target_globs": ["**/*.py", "**/*.pyi", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "cur.exec" + "ute(f'SELECT * FROM users WHERE id = {uid}')",
                "negative": "cur.execute('SELECT * FROM users WHERE id = ?', (uid,))",
            },
        },
        {
            "trap_id": "TRAP-APP-003",
            "domain": "appsec-hygiene",
            "title": "Wildcard Network Bind Address",
            "trigger_pattern": r"""['"]0\.0\.0\.0['"]""",
            "forbidden_claim_or_action": "Binding local servers to 0.0.0.0 instead of loopback 127.0.0.1.",
            "remediation": "Bind local services to 127.0.0.1 unless explicitly required behind container ingress per bandit B104.",
            "match_mode": "line",
            "target_globs": ["**/*.py", "**/*.ts", "**/*.js", "**/*.go", "**/*.rs", "**/*.yaml", "**/*.yml", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "server.listen(port=8080, host='0.0." + "0.0')",
                "negative": "server.listen(port=8080, host='127.0.0.1')",
            },
        },
        {
            "trap_id": "TRAP-APP-004",
            "domain": "appsec-hygiene",
            "title": "DOM HTML Injection Sink",
            "trigger_pattern": r"\.(?:innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML\s*\()",
            "forbidden_claim_or_action": "Assigning raw strings directly to innerHTML, outerHTML, or insertAdjacentHTML without sanitization.",
            "remediation": "Assign textContent or sanitize markup via DOMPurify before DOM HTML insertion per eslint-plugin-no-unsanitized.",
            "match_mode": "line",
            "target_globs": ["**/*.js", "**/*.jsx", "**/*.ts", "**/*.tsx", "**/*.mjs", "**/*.cjs", "**/*.svelte", "**/*.vue", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "el.inner" + "HTML = userInput;",
                "negative": "el.textContent = userInput;",
            },
        },
    ),
}

# Starter pack positive fixtures escape trigger prefixes (\x23 = '#', \x3c = '<',
# \x40 = '@') so scanning traps.py itself never produces self-referential matches.
STARTER_TRAP_PACKS: Dict[str, Tuple[Dict[str, Any], ...]] = {
    "generic": (
        {
            "trap_id": "TRAP-GEN-001",
            "domain": "vcs-hygiene",
            "title": "Unresolved Git Merge Conflict Marker",
            "trigger_pattern": r"^(?:<{7}|>{7}|\|{7})\s+\S+",
            "forbidden_claim_or_action": (
                "Leaving unresolved git merge conflict markers in source, configuration, or documentation files."
            ),
            "remediation": (
                "Resolve all merge conflict branches completely and run git diff --check before committing."
            ),
            "match_mode": "line",
            "target_globs": ["**", "!tests/**", "!**/tests/**"],
            "fixtures": {
                "positive": "\x3c\x3c\x3c\x3c\x3c\x3c\x3c HEAD\nconst port = 8080;\n=======\nconst port = 9090;\n\x3e\x3e\x3e\x3e\x3e\x3e\x3e main",
                "negative": "Summary\n=======\nconst port = 8080;",
            },
        },
    ),
    "python": (
        {
            "trap_id": "TRAP-PY-001",
            "domain": "python-hygiene",
            "title": "Silent Broad Exception Pass",
            "trigger_pattern": (
                r"^([ \t]*)except\s+(?:Exception|BaseException)(?:\s+as\s+[A-Za-z_]\w*)?\s*:"
                r"(?:[ \t]*pass\b|[ \t]*(?:#[^\r\n]*)?\r?\n\1[ \t]+pass\b)"
            ),
            "forbidden_claim_or_action": (
                "Swallowing broad Exception or BaseException blocks with a silent pass statement."
            ),
            "remediation": (
                "Catch narrow exception tuples (such as OSError or ValueError) and handle or log failures explicitly per ruff S110."
            ),
            "match_mode": "multiline",
            "target_globs": ["**/*.py", "**/*.pyi", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "def read_cfg():\n    try:\n        return load()\n    ex" + "cept Exception:\n        pass",
                "negative": "def read_cfg():\n    try:\n        return load()\n    except (OSError, ValueError) as exc:\n        logger.warning('cfg error: %s', exc)",
            },
        },
        {
            "trap_id": "TRAP-PY-002",
            "domain": "python-hygiene",
            "title": "Unscoped Type Ignore Comment",
            "trigger_pattern": r"#\s*type:\s*ignore\s*(?:$|[^\[\s]|\[[^\]A-Za-z0-9_]*\])",
            "forbidden_claim_or_action": (
                "Using bare \x23 type: ignore comments without scoping the specific error code in brackets."
            ),
            "remediation": (
                "Resolve the static type mismatch or scope the suppression to an explicit code like \x23 type: ignore[attr-defined] per mypy ignore-without-code and ruff PGH003."
            ),
            "match_mode": "multiline",
            "target_globs": ["**/*.py", "**/*.pyi", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "result = dynamic_dispatch(payload)  \x23 type: ignore",
                "negative": "result = dynamic_dispatch(payload)  \x23 type: ignore[no-any-return]",
            },
        },
    ),
    "typescript": (
        {
            "trap_id": "TRAP-TS-001",
            "domain": "typescript-hygiene",
            "title": "Unjustified TypeScript Directive Suppression",
            "trigger_pattern": r"//\s*@ts-(?:ignore|nocheck)\b(?![ \t]*(?::|--|-)?[ \t]*[A-Za-z0-9_]{3,})",
            "forbidden_claim_or_action": (
                "Suppressing TypeScript compiler diagnostics with bare // @ts-ignore or // @ts-nocheck without an inline rationale."
            ),
            "remediation": (
                "Fix the type error or replace with @ts-expect-error followed by a root-cause rationale per @typescript-eslint/ban-ts-comment."
            ),
            "match_mode": "line",
            "target_globs": [
                "**/*.ts",
                "**/*.tsx",
                "**/*.js",
                "**/*.jsx",
                "**/*.mjs",
                "**/*.cjs",
                "**/*.svelte",
                "**/*.vue",
                *_NON_TEST_CODE_GLOBS,
            ],
            "fixtures": {
                "positive": "// \x40ts-ignore\nconst unsafeVal: number = rawInput;",
                "negative": "// \x40ts-ignore -- vendor typedef omits optional signal parameter\nconst unsafeVal: number = rawInput;",
            },
        },
        {
            "trap_id": "TRAP-TS-002",
            "domain": "typescript-hygiene",
            "title": "Empty Promise Catch Handler",
            "trigger_pattern": (
                r"\.catch\(\s*(?:(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|function\s*\([^)]*\))\s*\{\s*\}\s*\)"
            ),
            "forbidden_claim_or_action": (
                "Swallowing rejected promises with an empty .catch(() => {}) callback."
            ),
            "remediation": (
                "Log diagnostic context, return a typed fallback value, or rethrow inside promise catch handlers per @typescript-eslint/no-empty-function."
            ),
            "match_mode": "multiline",
            "target_globs": [
                "**/*.ts",
                "**/*.tsx",
                "**/*.js",
                "**/*.jsx",
                "**/*.mjs",
                "**/*.cjs",
                "**/*.svelte",
                "**/*.vue",
                *_NON_TEST_CODE_GLOBS,
            ],
            "fixtures": {
                "positive": "await syncRemoteState().catch" + "(() => {});",
                "negative": "await syncRemoteState().catch((err) => { console.error('sync failed', err); throw err; });",
            },
        },
        {
            "trap_id": "TRAP-TS-003",
            "domain": "typescript-hygiene",
            "title": "Unsafe TypeScript Any Type Assertion",
            # Accepted limitation: string literals such as "as any." can match when the lexer does not mask strings.
            "trigger_pattern": r"\bas[ \t]+any(?:\[\s*\])?(?:[ \t]*[;,)\]}|&?:./<>]|[ \t]+as[ \t]|$)",
            "forbidden_claim_or_action": (
                "Bypassing TypeScript static type checking with an 'as any' type assertion."
            ),
            "remediation": (
                "Replace 'as any' with 'unknown' plus a runtime type guard or narrow interface per @typescript-eslint/no-explicit-any."
            ),
            "match_mode": "line",
            "target_globs": [
                "**/*.ts",
                "**/*.tsx",
                *_NON_TEST_CODE_GLOBS,
            ],
            "fixtures": {
                "positive": "const parsed = rawPayload " + "as any;",
                "negative": "const parsed: unknown = rawPayload;",
            },
        },
    ),
    "rust": (
        {
            "trap_id": "TRAP-RS-001",
            "domain": "rust-hygiene",
            "title": "Blanket Rust Warnings Suppression",
            "trigger_pattern": r"#!?\[\s*allow\(\s*warnings\s*\)\s*\]",
            "forbidden_claim_or_action": (
                "Disabling all rustc diagnostics across an item or crate with #[allow(warnings)] or #![allow(warnings)]."
            ),
            "remediation": (
                "Fix the underlying compiler warnings or scope a specific lint attribute such as \x23[expect(clippy::too_many_arguments)] per clippy."
            ),
            "match_mode": "line",
            "target_globs": ["**/*.rs", "!tests/**", "!**/tests/**", "!**/benches/**"],
            "fixtures": {
                "positive": "\x23![allow(warnings)]\npub fn compute() -> usize { 42 }",
                "negative": "\x23[allow(clippy::too_many_arguments)]\npub fn compute() -> usize { 42 }",
            },
        },
        {
            "trap_id": "TRAP-RS-002",
            "domain": "rust-hygiene",
            "title": "Empty Rust Result Err Block",
            "trigger_pattern": r"\bif\s+let\s+Err\s*\([^)]*\)\s*=\s*[^{;\n]+\{\s*\}",
            "forbidden_claim_or_action": (
                "Silently discarding Result::Err variants with an empty if let Err(...) = ... {} block."
            ),
            "remediation": (
                "Propagate failures with ?, emit structured error telemetry, or handle recovery explicitly per clippy."
            ),
            "match_mode": "multiline",
            "target_globs": ["**/*.rs", "!tests/**", "!**/tests/**", "!**/benches/**"],
            "fixtures": {
                "positive": "if let " + "Err(_err) = stream.flush() {}",
                "negative": "if let Err(err) = stream.flush() { eprintln!(\"flush failed: {err}\"); }",
            },
        },
        {
            "trap_id": "TRAP-RS-003",
            "domain": "rust-hygiene",
            "title": "Unchecked Rust Unwrap, Expect, or Panic in Production",
            "trigger_pattern": (
                r'^(?:[^/"\n]|/(?![/*])|"(?:\\.|[^"\\])*")*'
                r'(?:\.(?:unwrap\s*\(\s*\)|expect\s*\()|\bpanic!\s*\()'
            ),
            "forbidden_claim_or_action": (
                "Calling .unwrap\x28), .expect\x28), or panic!\x28) in production Rust modules, "
                "risking unrecoverable thread panics."
            ),
            "remediation": (
                "Propagate failures with ?, use unwrap_or_else for fallback defaults, "
                "or return Result per clippy::unwrap_used."
            ),
            "match_mode": "line",
            "target_globs": ["**/*.rs", "!tests/**", "!**/tests/**", "!**/benches/**", "!**/examples/**"],
            "fixtures": {
                "positive": "let cfg = load_cfg()." + "unwrap();",
                "negative": "let cfg = load_cfg()?;\nlet port = maybe_port.unwrap_or(8080);",
            },
        },
        {
            "trap_id": "TRAP-RS-004",
            "domain": "rust-hygiene",
            "title": "Unfinished Rust Stub Macro",
            "trigger_pattern": (
                r'^(?:[^/"\n]|/(?![/*])|"(?:\\.|[^"\\])*")*\b(?:todo|unimplemented)!\s*\('
            ),
            "forbidden_claim_or_action": (
                "Leaving unfinished to" + "do!\x28) or unimplemented!\x28) stub macros in production Rust code paths."
            ),
            "remediation": (
                "Complete the implementation or return an explicit Result::Err variant before committing per clippy::todo."
            ),
            "match_mode": "line",
            "target_globs": ["**/*.rs", "!tests/**", "!**/tests/**", "!**/benches/**", "!**/examples/**"],
            "fixtures": {
                "positive": "pub fn parse() -> usize { to" + "do!(\"wire parser\") }",
                "negative": "pub fn parse() -> Result<usize, ParseError> { Result::Err(ParseError::Unsupported) }",
            },
        },
    ),
    "go": (
        {
            "trap_id": "TRAP-GO-001",
            "domain": "go-hygiene",
            "title": "Empty Go Error Check Branch",
            "trigger_pattern": r"\bif\s+(?:[^{;\n]+;\s*)?err\s*!=\s*nil\s*\{\s*\}",
            "forbidden_claim_or_action": (
                "Ignoring non-nil Go errors inside an empty if err != nil {} branch."
            ),
            "remediation": (
                "Return wrapped error context via fmt.Errorf with %w or handle recovery explicitly per errcheck."
            ),
            "match_mode": "multiline",
            "target_globs": ["**/*.go", "!**/*_test.go", "!tests/**", "!**/tests/**"],
            "fixtures": {
                "positive": "if " + "err != nil {\n}",
                "negative": "if err != nil {\n\treturn fmt.Errorf(\"write frame: %w\", err)\n}",
            },
        },
    ),
    "verification": (
        {
            "trap_id": "TRAP-VER-001",
            "domain": "verification-hygiene",
            "title": "Unjustified Skipped Test",
            "trigger_pattern": (
                r"@unittest\.skip\(\s*(?:['\"]\s*['\"]\s*)?\)"
                r"|@(?:pytest\.)?mark\.skip(?:\s*$|\s*[^\s(\w]|\(\s*(?:reason\s*=\s*['\"]\s*['\"]\s*)?\))"
                r"|\b(?:it|test)\.skip\("
                r"|#\[\s*ignore\s*\]"
            ),
            "forbidden_claim_or_action": (
                "Skipping tests without a tracked reason via \x40unittest.skip(\"\"), bare \x40pytest.mark.skip, "
                "it.skip\x28), test.skip\x28), or bare \x23[ignore]."
            ),
            "remediation": (
                "Fix the failing test or document a tracked reason using skip(reason=...) in Python, "
                "eslint-plugin-jest/no-disabled-tests rules in JS/TS, or clippy::ignore_without_reason in Rust."
            ),
            "match_mode": "multiline",
            "target_globs": [
                "**/*.py",
                "**/*.ts",
                "**/*.tsx",
                "**/*.js",
                "**/*.jsx",
                "**/*.mjs",
                "**/*.cjs",
                "**/*.rs",
            ],
            "fixtures": {
                "positive": "\x40pytest.mark.skip\ndef test_flaky_checkout():\n    assert True",
                "negative": "\x40pytest.mark.skip(reason='Blocked on upstream fix #42')\ndef test_flaky_checkout():\n    assert True",
            },
        },
        {
            "trap_id": "TRAP-VER-002A",
            "domain": "verification-hygiene",
            "title": "Blanket Python Noqa Suppression",
            "trigger_pattern": r"#\s*noqa\s*(?:$|[^\s\w:]|:\s*(?:$|[^\s\w-]))",
            "forbidden_claim_or_action": (
                "Using bare \x23 noqa comments without scoping specific rule codes."
            ),
            "remediation": (
                "Fix the underlying diagnostic or scope the suppression to an explicit rule code (such as \x23 noqa: E501) "
                "per ruff PGH004."
            ),
            "match_mode": "multiline",
            "target_globs": ["**/*.py", "**/*.pyi", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "val = compute()  \x23 noqa",
                "negative": "val = compute()  \x23 noqa: E501",
            },
        },
        {
            "trap_id": "TRAP-VER-002B",
            "domain": "verification-hygiene",
            "title": "Blanket ESLint Disable Suppression",
            "trigger_pattern": r"(?://|/\*)\s*eslint-disable(?:-next-line|-line)?[ \t]*(?:$|[^ \t\w@/-])",
            "forbidden_claim_or_action": (
                "Using bare /\x2f eslint-disable or /* eslint-disable */ comments without scoping specific rule codes."
            ),
            "remediation": (
                "Fix the underlying diagnostic or scope the suppression to an explicit rule code "
                "per eslint-comments/no-unlimited-disable."
            ),
            "match_mode": "multiline",
            "target_globs": [
                "**/*.ts",
                "**/*.tsx",
                "**/*.js",
                "**/*.jsx",
                "**/*.mjs",
                "**/*.cjs",
                *_NON_TEST_CODE_GLOBS,
            ],
            "fixtures": {
                "positive": "/\x2f eslint-disable\nconst a = 1;",
                "negative": "// eslint-disable-next-line no-console\nconsole.log(1);",
            },
        },
        {
            "trap_id": "TRAP-VER-002C",
            "domain": "verification-hygiene",
            "title": "Blanket Go Nolint Suppression",
            "trigger_pattern": r"//\s*nolint\s*(?:$|[^\s\w:]|:\s*(?:$|[^\s\w,-]))",
            "forbidden_claim_or_action": (
                "Using bare /\x2f nolint comments without scoping specific linter names."
            ),
            "remediation": (
                "Fix the underlying diagnostic or scope the suppression to an explicit linter name "
                "(such as /\x2f nolint:errcheck) per nolintlint."
            ),
            "match_mode": "multiline",
            "target_globs": ["**/*.go", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "/\x2f nolint\nfunc main() {}",
                "negative": "// nolint:errcheck\nfunc main() {}",
            },
        },
        {
            "trap_id": "TRAP-VER-003",
            "domain": "verification-hygiene",
            "title": "Unresolved Citation or Verification Placeholder",
            "trigger_pattern": r"(?i)\[CITATION NEEDED\]|\bTODO:\s*cite\b|\[UNVERIFIED\]",
            "forbidden_claim_or_action": (
                "Leaving unresolved \x5bCITATION NEEDED\x5d, TODO:\x20cite, or \x5bUNVERIFIED\x5d placeholders in Markdown documentation."
            ),
            "remediation": (
                "Replace placeholder tags with a verified primary-source citation, file-and-line reference, "
                "or [INFERENCE: LOW | MEDIUM | HIGH] uncertainty label."
            ),
            "match_mode": "line",
            "target_globs": ["**/*.md", "**/*.mdx", *_NON_TEST_CODE_GLOBS],
            "fixtures": {
                "positive": "Benchmark latency improved by 40% \x5bCITATION NEEDED\x5d.",
                "negative": "Benchmark latency improved by 40% (Smith et al., 2026, Table 2).",
            },
        },
    ),
}

__all__ = ["OPT_IN_TRAP_PACKS", "STARTER_TRAP_PACKS"]
