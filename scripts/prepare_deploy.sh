#!/bin/bash
set -euo pipefail

# Clean up previous build
rm -rf dist

# Create dist directory
mkdir -p dist

# Copy all files from docs to dist (Root deployment, including CNAME)
echo "Copying files to dist/ (Root)..."
cp -r docs/* dist/

# Create docs subdirectory for /docs path support
echo "Copying files to dist/docs/ (Docs subdirectory)..."
mkdir -p dist/docs
cp -r docs/* dist/docs/

# Resolve local javascript-obfuscator binary (avoids network installs during offline builds)
OBFUSCATOR="./node_modules/.bin/javascript-obfuscator"
if [ ! -x "$OBFUSCATOR" ]; then
  OBFUSCATOR="npx --no-install javascript-obfuscator"
fi

# Obfuscate JS files for Root
echo "Obfuscating JavaScript files (Root)..."
$OBFUSCATOR docs/assets/js/ --output dist/assets/js/ --options-preset high-obfuscation

# Obfuscate JS files for Docs
echo "Obfuscating JavaScript files (Docs subdirectory)..."
$OBFUSCATOR docs/assets/js/ --output dist/docs/assets/js/ --options-preset high-obfuscation

# Add .nojekyll to prevent Jekyll processing
touch dist/.nojekyll

# Verify custom domain CNAME is present in dist/
if [ ! -f "dist/CNAME" ] && [ -f "docs/CNAME" ]; then
  cp docs/CNAME dist/CNAME
fi

# Ensure correct permissions for deployment
chmod -R 755 dist

echo "Build complete. Output in dist/"
