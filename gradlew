#!/bin/sh

# Gradle wrapper script - simplified version
# For full functionality, run: gradle wrapper --gradle-version 7.6

if [ -z "$JAVA_HOME" ]; then
    echo "Error: JAVA_HOME not set. Please set JAVA_HOME to Java 17+ installation"
    exit 1
fi

if [ -z "$GHIDRA_INSTALL_DIR" ]; then
    echo "Error: GHIDRA_INSTALL_DIR not set. Please set GHIDRA_INSTALL_DIR to your Ghidra installation"
    exit 1
fi

# Use gradle if available, otherwise warn
if command -v gradle >/dev/null 2>&1; then
    gradle "$@"
else
    echo "Gradle not found. Please install Gradle 7.6+ or run 'gradle wrapper' to create proper wrapper"
    exit 1
fi
