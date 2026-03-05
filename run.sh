#!/usr/bin/env bash
# run.sh — Build and launch SecureShare

set -e

echo "⬡ SecureShare — Build Script"
echo "──────────────────────────────"

# Check for Rust
if ! command -v cargo &> /dev/null; then
    echo "❌ Rust not found. Install from https://rustup.rs"
    echo "   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    exit 1
fi

echo "✓ Rust $(rustc --version)"

# Install Linux GTK dependency if needed
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    if ! pkg-config --libs gtk+-3.0 &> /dev/null 2>&1; then
        echo "Installing GTK3 (required for native GUI)..."
        # Detect distro
        if command -v pacman &> /dev/null; then
            sudo pacman -S --needed gtk3
        elif command -v apt-get &> /dev/null; then
            sudo apt-get install -y libgtk-3-dev
        elif command -v dnf &> /dev/null; then
            sudo dnf install -y gtk3-devel
        else
            echo "Please install GTK3 dev libraries for your distro."
            exit 1
        fi
    fi
fi

echo ""
echo "Building in release mode..."
cargo build --release 2>&1

echo ""
echo "✅ Build complete!"
echo ""
echo "Launching SecureShare..."
./target/release/secureshare
