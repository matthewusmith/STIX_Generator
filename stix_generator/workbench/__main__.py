"""Start the STIX Workbench server.

Usage:
    python -m stix_generator.workbench [--port 8000] [--data data]

Then open http://localhost:8000 in a browser. Binds to 127.0.0.1 only: the server has
no authentication, so it must not be reachable from other machines.
"""

import argparse
import os
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

from stix_generator.extraction.extractor import default_model
from stix_generator.workbench.server import create_app

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    load_dotenv(PROJECT_ROOT / ".env")
    model = default_model()  # after load_dotenv, so STIX_GENERATOR_MODEL in .env counts
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--data", type=Path, default=PROJECT_ROOT / "data", help="data folder (default: the repo's data/)")
    parser.add_argument("--model", default=model, help=f"Claude model for extraction (default: {model})")
    args = parser.parse_args()

    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("WARNING: ANTHROPIC_API_KEY is not set (check .env); runs will fail at extraction.")

    app = create_app(args.data.resolve(), model=args.model)
    print(f"STIX Workbench: http://localhost:{args.port}   (data: {args.data.resolve()}, model: {args.model})")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
