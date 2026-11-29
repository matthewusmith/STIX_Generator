"""CLI scaffolding shared by stix_generator.pipeline and stix_generator.evaluation."""

import argparse
from pathlib import Path

from stix_generator.extraction.extractor import default_model


def add_extraction_args(parser: argparse.ArgumentParser) -> None:
    """Adds the report path, --model, and --critic args common to both CLIs. Call it after
    loading .env, so the --model default picks up STIX_GENERATOR_MODEL from there."""
    parser.add_argument("report", type=Path, help="Path to a .pdf, .txt, or .md CTI report")
    model = default_model()
    parser.add_argument("--model", type=str, default=model, help=f"Claude model to use for extraction (default: {model})")
    parser.add_argument(
        "--critic",
        action="store_true",
        help="Run an extra self-critique pass after extraction to catch hallucinations/omissions "
        "(one extra API call)",
    )
    parser.add_argument(
        "--no-verifier",
        action="store_true",
        help="Skip pass C (relationship verification); two-pass mode for A/B comparison",
    )


def print_extraction_warnings(warnings: list[str], indent: str = "  ") -> None:
    for warning in warnings:
        print(f"{indent}EXTRACTION NOTE: {warning}")
