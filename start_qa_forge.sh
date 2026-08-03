#!/bin/bash
echo "=================================================="
echo "Starting QA Forge Web Application (SECURE)..."
echo "=================================================="
echo ""
echo "Application will be available at: https://127.0.0.1:8000"
echo ""
echo "[!] Browser may warn about 'Self-Signed Certificate'."
echo "[!] Click 'Advanced' -> 'Proceed to 127.0.0.1' to continue."
echo ""
echo "[!] Please keep this terminal open to keep the server running."
echo "[!] To STOP the application, simply press 'Ctrl + C' here."
echo ""
echo "Initializing server backend..."
echo ""

# Support both Windows bash environments and standard Linux/macOS
if [ -f "venv/Scripts/activate" ]; then
    source venv/Scripts/activate
elif [ -f "venv/bin/activate" ]; then
    source venv/bin/activate
fi

echo "[SSL] Verifying certificates..."
python3 generate_certs.py || python generate_certs.py

uvicorn backend.main:app --host 127.0.0.1 --port 8000 --ssl-keyfile key.pem --ssl-certfile cert.pem --reload
