# ScamShield

ScamShield is a Full Stack Development Lab project-based learning (PBL) project. The Django app helps users review suspicious messages and URLs, keep analysis history, and share community scam reports. Its analysis is advisory.

## Run locally

```sh
python -m venv .venv
python -m pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Activate the virtual environment after creating it. Open http://127.0.0.1:8000/ and register a local account. The project creates its SQLite database through migrations.

The local development configuration uses a fresh signing key if DJANGO_SECRET_KEY is unset. Set that environment variable to keep sessions valid across restarts.

## Tests

```sh
python manage.py test
```
