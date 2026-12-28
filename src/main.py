"""Entry point of run.sh: the command line of the service."""
import sys

from maya_cve_scanner.cli import main

sys.exit(main())
