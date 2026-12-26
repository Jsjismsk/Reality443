"""Build an offline website preview into a new directory."""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.manager import create_gallery, host, site_brand


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", help="A domain such as www.pineatlas.example")
    parser.add_argument("output", type=Path, help="New output directory")
    args = parser.parse_args()
    domain = host(args.domain)
    args.output.mkdir(parents=True, exist_ok=False)
    create_gallery(args.output, domain)
    print(site_brand(domain), "·", args.output / "index.html")


if __name__ == "__main__":
    main()
