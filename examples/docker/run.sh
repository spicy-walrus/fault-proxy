#!/bin/sh
# Build, run the tests, and remove every container, image, volume and network this run made. Exits with the tests' code.
cd "$(dirname "$0")" || exit 1
compose() { docker compose -p "zesty-example-$$" "$@"; }
trap 'compose down --volumes --rmi local --timeout 5' EXIT
trap 'exit 130' INT TERM
compose up --build --exit-code-from tests
