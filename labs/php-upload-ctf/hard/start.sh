#!/bin/bash
set -u
export PYTHONDONTWRITEBYTECODE=1
python3 /app/flag_service.py &
exec python3 /app/server.py
