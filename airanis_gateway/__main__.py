import logging

import uvicorn

from . import config
from .app import create_app

logging.basicConfig(level=logging.INFO)
cfg = config.load()
uvicorn.run(create_app(cfg), host=cfg.host, port=cfg.port, proxy_headers=False)
