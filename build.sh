#!/bin/sh
# Builds jwt-suite.jar from src/ with the JDK that ships with Open Suite.
# No other toolchain is needed: the suite's classes are Java 25 and its
# runtime includes javac and jar. A JDK older than 25 cannot compile
# against them, so use the bundled one.
#
# Usage:
#   ./build.sh /path/to/OpenSuite
# or export OSROOT first and run ./build.sh with no argument.

set -e

OSROOT="${1:-${OSROOT:-}}"
if [ -z "$OSROOT" ]; then
    echo "Usage: ./build.sh /path/to/OpenSuite"
    echo "   or: export OSROOT=/path/to/OpenSuite && ./build.sh"
    exit 1
fi
if [ ! -d "$OSROOT/app" ]; then
    echo "$OSROOT does not look like an Open Suite folder: no 'app' directory in it."
    exit 1
fi
JAVAC="$OSROOT/runtime/bin/javac"
JAR="$OSROOT/runtime/bin/jar"
if [ ! -x "$JAVAC" ] && [ ! -x "$JAVAC.exe" ]; then
    echo "No javac in $OSROOT/runtime/bin - is that the Open Suite folder?"
    exit 1
fi

rm -rf build
"$JAVAC" -cp "$OSROOT/app/*" -d build src/jwtsuite/JwtSuite.java
mkdir -p build/META-INF/services
printf 'jwtsuite.JwtSuite\n' > build/META-INF/services/opensuite.core.ToolModule
"$JAR" --create --file jwt-suite.jar -C build .
echo "Built jwt-suite.jar"
