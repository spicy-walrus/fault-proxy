#!/bin/sh
# Build, run the tests, and remove every container, image, volume and network this run made. Exits with the tests' code.
cd "$(dirname "$0")" || exit 1
project="zesty-example-$$"
compose() { docker compose -p "$project" "$@"; }
# By name too: after a failed build there are no containers, and `down` then leaves the image that did build.
trap 'compose down --volumes --rmi local --timeout 5; docker image rm "$project-zesty" "$project-tests" >/dev/null 2>&1' EXIT
trap 'exit 130' INT TERM
compose up --build --exit-code-from tests
