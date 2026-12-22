"""Module entrypoint for `python -m agentbox.cli`."""

import sys

from agentbox.cli.main import main

if __name__ == "__main__":
    sys.exit(main())
