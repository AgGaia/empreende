
# ============================================================
# INICIALIZAÇÃO
# ============================================================

if __name__ == "__main__":

    if len(sys.argv) > 1 and sys.argv[1] == "criar-admin":

        with app.app_context():
            criar_admin()

    else:

        app.run(
            host="0.0.0.0",
            port=int(os.getenv("PORT", 5000)),
            debug=(
                os.getenv("FLASK_DEBUG", "false").lower()
                == "true"
            )
        )
