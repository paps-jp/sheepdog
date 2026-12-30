"""Dev launcher: SQLite in server/dev.db, runs uvicorn on 127.0.0.1:8099.
For production use gunicorn+uvicorn workers behind nginx TLS (see README).

SHEEPDOG_DEV_HOST: the address to listen on (default 127.0.0.1, this PC only).
Set it to 0.0.0.0 only for a test with a virtual machine that has to reach this
server over plain http (docs/vm-test-guide.ja.md); the PC's firewall then has to
let port 8099 in, and anybody on that network can reach the dev console."""
import os
import pathlib

_here = pathlib.Path(__file__).resolve().parent
os.environ.setdefault("SHEEPDOG_DB_URL", "sqlite:///" + str(_here / "dev.db"))
os.environ.setdefault("SHEEPDOG_ENV", "dev")

import uvicorn  # noqa: E402

if __name__ == "__main__":
    uvicorn.run("app.main:app", host=os.environ.get("SHEEPDOG_DEV_HOST", "127.0.0.1"), port=8099, log_level="info")
