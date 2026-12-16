#!/bin/sh
# Compatibility entry point retained to fail closed while CV1835 is evidence-only.

printf '%s\n' 'ERROR: CV1835 complete firmware image build is NOT IMPLEMENTED.' >&2
printf '%s\n' 'For offline bootstrap components, use scripts/compose_cv1835_bootstrap.py --help.' >&2
printf '%s\n' 'No flag or environment override can authorize a complete firmware build here.' >&2
exit 78
