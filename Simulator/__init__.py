# Simulator/__init__.py

from flask import Flask
import logging
import uuid

from Simulator.utils.logging_manager import setup_logger

from Simulator.routes.web_routes import web_bp
from Simulator.routes.module_routes import module_bp

#Flask 애플리케이션 인스턴스 생성 및 설정
def create_app():
    app = Flask(__name__)

    app.config['SECRET_KEY'] = str(uuid.uuid4())

    setup_logger('SimulatorApp') # SimulatorApp 이름으로 로거 설정
    logger = logging.getLogger(__name__)

    # Blueprint 등록
    app.register_blueprint(web_bp)
    app.register_blueprint(module_bp)
    
    logger.debug("Flask 애플리케이션이 생성되고 Blueprint가 등록되었습니다.")
    
    return app