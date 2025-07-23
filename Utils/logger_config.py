#Utils/logger_config.py

import logging
import os
from datetime import datetime

def setup_logger(name, log_file, console_output=True):
    logger=logging.getLogger(name)