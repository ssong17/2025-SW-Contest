# Simulator/__init__.py

from flask import Flask
import logging

from Simulator.utils.logging_manager import setup_logging

from Simulator.routes.web_routes import web_bp
from Simulator.routes.module_routes import module_bp

def create_app(): 
    app = Flask(__name__)
    
    setup_logging('SimaultorApp') #로깅 설정 초기화
    logger = logging.getLogger(__name__)
    
    #추후 Flask 애플리케이션 설정 추가
    
    app.register_blueprint(web_bp)
    app.register_blueprint(module_bp)
    
    logger.info("Flask 애플리케이션이 생성되고 blueprint가 등록되었습니다.")
    
    return app