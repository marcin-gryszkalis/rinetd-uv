#!/usr/bin/env bash
# Extract the example configuration from DOCUMENTATION.md into rinetd-uv.yaml
# This ensures the example in the documentation stays in sync with the distributed config file

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SOURCE="$SCRIPT_DIR/DOCUMENTATION.md"
OUTPUT_YAML="$SCRIPT_DIR/rinetd-uv.yaml"

# Check if source file exists
if [ ! -f "$SOURCE" ]; then
    echo "Error: Source file not found: $SOURCE"
    exit 1
fi

echo "Extracting example configuration from DOCUMENTATION.md..."

# Strategy: first code block of the "## EXAMPLE CONFIGURATION" section
awk '
    /^## EXAMPLE CONFIGURATION/ { in_section = 1; next }
    /^## / && in_section { exit }
    in_section && /^```(yaml)?$/ && !in_block { in_block = 1; next }
    in_section && /^```$/ && in_block { exit }
    in_section && in_block { print }
' "$SOURCE" > "$OUTPUT_YAML"

# Verify extraction succeeded (file should not be empty)
if [ ! -s "$OUTPUT_YAML" ]; then
    echo "Error: Failed to extract YAML configuration - output file is empty"
    echo "Check that DOCUMENTATION.md contains an '## EXAMPLE CONFIGURATION' section with a code block"
    exit 1
fi

LINES_YAML=$(wc -l < "$OUTPUT_YAML")
echo "YAML configuration extracted: $OUTPUT_YAML ($LINES_YAML lines)"
