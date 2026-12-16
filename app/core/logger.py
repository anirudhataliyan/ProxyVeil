import logging
import os
import sys


def configure_logging() -> logging.Logger:
    level_name = os.getenv("PROXYVEIL_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        stream=sys.stderr,
    )
    logger = logging.getLogger("proxyveil")
    logger.setLevel(level)
    return logger
