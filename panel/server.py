from __future__ import annotations

import ssl

import uvicorn

from . import certgen
from . import settings as cfg


def _ssl_context_factory(
    _config: uvicorn.Config, _default_factory
) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cfg.CERT_PATH), str(cfg.KEY_PATH))
    certgen.set_tls_context(context)
    return context


def main() -> None:
    certgen.ensure_cert()
    config = uvicorn.Config(
        "panel.main:app",
        host=cfg.PANEL_HOST,
        port=cfg.PANEL_PORT,
        workers=1,
        access_log=False,
        ssl_context_factory=_ssl_context_factory,
    )
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
