#!/bin/bash

# ============================================
# Automotive OTA Security Framework
# Simple Setup and Run Script
# ============================================

echo "=========================================="
echo "Automotive OTA Security Framework"
echo "=========================================="
echo ""

# Step 1: Install dependencies
echo "Step 1: Installing dependencies..."
pip install cryptography
echo "✓ Dependencies installed"
echo ""

# Step 2: Run main framework
echo "Step 2: Running main OTA security framework..."
echo ""
python ota_security_framework.py
echo ""

# Step 3: Run penetration tests
echo "Step 3: Running penetration testing suite..."
echo ""
python attack_simulation.py
echo ""

echo "=========================================="
echo "✓ All demonstrations completed!"
echo "=========================================="