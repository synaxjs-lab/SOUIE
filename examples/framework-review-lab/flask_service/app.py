# Static configuration specimen only; no application is instantiated.
from flask import Flask
fixture.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=False)
