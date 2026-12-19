"""Entry point of run.sh: the command line of the service."""
import sys

from gustav_security_scanner.cli import main

sys.exit(main())
