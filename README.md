# Grande Studio — Paketa Komplete v17

- `app.py`: Shton logimin `[BOOKING_SAVED]`, `[PUSH_ADMIN]`, `[PUSH_SUBSCRIBE]` dhe `[WEBPUSH:admin]`, si dhe mbrojtjen `keepalive` + `sendBeacon` + ridërgim automatik nëse mbyllet aplikacioni ose bie rrjeti.
- `requirements.txt`: Përfshin `pywebpush`, `py-vapid`, `cryptography`.
- `Procfile` & `render.yaml`: Startimi me Gunicorn.
