#!/bin/sh
python ml_service/service.py &
exec gunicorn run:app --bind 0.0.0.0:${PORT:-8080} --workers 2 --timeout 60