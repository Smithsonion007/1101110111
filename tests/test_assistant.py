"""Tests for the AURUM Master Codex response generator."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from aurum_codex.assistant import (
    PROMPT_TEXT,
    AurumResponseGenerator,
    _main,
    load_codex_prompt,
)


def test_generator_renders_structured_sections():
    generator = AurumResponseGenerator(
        task="Implement deterministic ledger hashing",
        assumptions=["Poseidon parameters audited", "Peer list is authenticated"],
        touched_files=[
            Path("ledger/hash.rs"),
            Path("ledger/hash.rs"),
            Path("docs/spec.md"),
        ],
        commands=("cargo test --all", "cargo fuzz run parser -- -runs=100000"),
    )

    sections = generator.generate_sections()
    assert sections["Plan"].count("ledger/hash.rs") == 1
    assert sections["Code"].count("- [ ] `ledger/hash.rs`") == 1
    assert "cargo fuzz run parser" in sections["Commands"]
    assert "Poseidon parameters audited" in sections["Risks & Checks"]
    assert "Peer list is authenticated" in sections["Risks & Checks"]
    assert "List file-specific diffs" not in sections["Code"]

    rendered = generator.render()
    assert rendered.count("**Plan**") == 1
    assert "**Commands**" in rendered


def test_generate_sections_are_actionable():
    generator = AurumResponseGenerator(task="Run CI checks")
    sections = generator.generate_sections()

    assert set(sections) == {
        "Plan",
        "Code",
        "Tests",
        "Commands",
        "Docs",
        "Risks & Checks",
        "Next",
    }
    assert sections["Plan"].startswith("- Mission: Run CI checks")
    assert "<command --flag>" in sections["Commands"]
    assert sections["Code"].startswith("- [ ] List file-specific diffs")


@pytest.mark.parametrize("use_default", [True, False])
def test_load_codex_prompt_round_trip(tmp_path, use_default):
    if use_default:
        default = load_codex_prompt(None)
        assert default.startswith("# AURUM MASTER CODEX")
        assert "## Mission" in default
        assert default == PROMPT_TEXT
    else:
        prompt_file = tmp_path / "codex.md"
        prompt_file.write_text("custom prompt", encoding="utf-8")
        assert load_codex_prompt(prompt_file) == "custom prompt"


def test_load_codex_prompt_missing_file(tmp_path):
    missing = tmp_path / "absent.md"
    with pytest.raises(FileNotFoundError):
        load_codex_prompt(missing)


def test_cli_outputs_markdown(capsys):
    exit_code = _main(
        [
            "Refine witness commitments",
            "--file",
            "circuits/witness.rs",
            "--assumption",
            "Trusted setup audited",
            "--command",
            "cargo test",
        ]
    )
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "**Plan**" in out
    assert "circuits/witness.rs" in out
    assert "Trusted setup audited" in out
    assert "cargo test" in out


def test_cli_outputs_json(capsys):
    exit_code = _main(
        [
            "Update docs",
            "--json",
        ]
    )
    assert exit_code == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["Plan"].startswith("- Mission: Update docs")
    assert "Docs" in payload
    assert payload["Commands"].startswith("```bash")
