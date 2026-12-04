"""Production WSGI entrypoint for MedTrack (Waitress / Gunicorn)."""

from app import create_app

application = create_app()
app = application

if __name__ == "__main__":
    import os

    from waitress import serve

    serve(
        application,
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", 8000)),
        threads=int(os.environ.get("WSGI_THREADS", 8)),
    )
